//! Pure-Rust route/DNS snapshot, subnet collision detection, and internet continuity checks (C008).
//!
//! Reads `/proc/net/route`, `/proc/net/ipv6_route`, and DNS resolver configuration directly
//! without spawning `ip` or mutating any network state.

use serde::{Deserialize, Serialize};
use std::fs;
use std::net::Ipv4Addr;

/// Single parsed IPv4 routing table entry from `/proc/net/route`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ipv4RouteEntry {
    /// Output interface name.
    pub iface: String,
    /// Destination network address.
    pub destination: Ipv4Addr,
    /// Gateway address (`0.0.0.0` for on-link routes).
    pub gateway: Ipv4Addr,
    /// Network mask.
    pub mask: Ipv4Addr,
    /// Route metric.
    pub metric: u32,
    /// Kernel route flags (`RTF_UP = 0x1`, `RTF_GATEWAY = 0x2`).
    pub flags: u32,
}

impl Ipv4RouteEntry {
    /// Returns whether this entry is a default route (`0.0.0.0/0`).
    pub fn is_default(&self) -> bool {
        self.destination == Ipv4Addr::UNSPECIFIED && self.mask == Ipv4Addr::UNSPECIFIED
    }

    /// Returns whether this route overlaps the given IPv4 CIDR `(network, prefix_len)`.
    pub fn overlaps_cidr(&self, net: Ipv4Addr, prefix_len: u8) -> bool {
        if self.is_default() || prefix_len > 32 {
            return false;
        }
        let target_mask = if prefix_len == 0 {
            0
        } else {
            u32::MAX << (32 - prefix_len)
        };
        let common = u32::from(self.mask) & target_mask;
        (u32::from(self.destination) & common) == (u32::from(net) & common)
    }
}

/// Captured baseline of host default routing and DNS configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteDnsBaseline {
    /// Active IPv4 default route (gateway + iface, metric ignored during comparison).
    pub default_v4_iface: Option<String>,
    /// Active IPv4 default gateway.
    pub default_v4_gateway: Option<Ipv4Addr>,
    /// Active IPv6 default route interface(s).
    pub default_v6_ifaces: Vec<String>,
    /// Nameservers seen in resolver configuration.
    pub dns_servers: Vec<String>,
    /// Whether an active overlapping subnet was detected for `192.168.49.0/24`.
    pub p2p_subnet_collisions: Vec<String>,
    /// Whether basic TCP/DNS reachability succeeded before the transfer started.
    pub pre_transfer_online: Option<bool>,
}

/// Result of comparing live routing/DNS state against a captured baseline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContinuityCheckResult {
    /// Whether default IPv4 route matches baseline (interface + gateway, ignoring NM metric bumps).
    pub default_v4_unchanged: bool,
    /// Whether default IPv6 route interface list matches baseline.
    pub default_v6_unchanged: bool,
    /// Whether DNS servers remain unchanged (no P2P DNS hijacking).
    pub dns_unchanged: bool,
    /// Whether any P2P interface became the default route.
    pub p2p_hijacked_default_route: bool,
    /// Human-readable summary of any deviations.
    pub issues: Vec<String>,
}

/// Parses `/proc/net/route` text into structured IPv4 route entries.
pub fn parse_proc_net_route(content: &str) -> Vec<Ipv4RouteEntry> {
    let mut entries = Vec::new();
    for line in content.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let Ok(dest) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        let Ok(gw) = u32::from_str_radix(cols[2], 16) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        let Ok(metric) = cols[6].parse::<u32>() else {
            continue;
        };
        let Ok(mask) = u32::from_str_radix(cols[7], 16) else {
            continue;
        };
        // /proc/net/route encodes addresses in host byte order.
        let to_ip = |v: u32| Ipv4Addr::from(v.to_le_bytes());
        entries.push(Ipv4RouteEntry {
            iface: cols[0].to_string(),
            destination: to_ip(dest),
            gateway: to_ip(gw),
            mask: to_ip(mask),
            metric,
            flags,
        });
    }
    entries
}

/// Parses `/proc/net/ipv6_route` and returns unique interface names holding a default route (`::/0`).
pub fn parse_proc_net_ipv6_default_ifaces(content: &str) -> Vec<String> {
    let mut ifaces = Vec::new();
    for line in content.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        let dest = cols[0];
        let prefix = cols[1];
        let iface = cols[9];
        if dest == "00000000000000000000000000000000"
            && prefix == "00"
            && iface != "lo"
            && !ifaces.iter().any(|i| i == iface)
        {
            ifaces.push(iface.to_string());
        }
    }
    ifaces.sort();
    ifaces
}

/// Returns interfaces whose non-default IPv4 route overlaps `target_net/prefix_len`
/// (ignoring `exclude_iface`, e.g. the session's own P2P link).
pub fn detect_subnet_collisions(
    routes: &[Ipv4RouteEntry],
    target_net: Ipv4Addr,
    prefix_len: u8,
    exclude_iface: Option<&str>,
) -> Vec<String> {
    let mut hits = Vec::new();
    for route in routes {
        if route.flags & 0x1 == 0 {
            continue;
        }
        if exclude_iface.is_some_and(|ex| ex == route.iface) {
            continue;
        }
        if route.overlaps_cidr(target_net, prefix_len) {
            let entry = format!(
                "{} ({}/{})",
                route.iface,
                route.destination,
                route.mask.to_bits().count_ones()
            );
            if !hits.contains(&entry) {
                hits.push(entry);
            }
        }
    }
    hits
}

/// Reads DNS servers from `/etc/resolv.conf`, and when the local `systemd-resolved` stub
/// (`127.0.0.53`) is active, also queries upstream servers via `resolvectl dns` (read-only).
pub fn read_dns_servers() -> Vec<String> {
    let mut servers = Vec::new();
    if let Ok(text) = fs::read_to_string("/etc/resolv.conf") {
        for line in text.lines() {
            let trimmed = line.trim();
            if let Some(rest) = trimmed.strip_prefix("nameserver") {
                let server = rest.split_whitespace().next().unwrap_or("");
                if !server.is_empty() && !servers.iter().any(|s| s == server) {
                    servers.push(server.to_string());
                }
            }
        }
    }
    if servers.iter().any(|s| s == "127.0.0.53") {
        if let Ok(out) = std::process::Command::new("resolvectl")
            .env("LC_ALL", "C")
            .args(["dns"])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                for line in text.lines() {
                    if let Some((_, rest)) = line.split_once(':') {
                        for tok in rest.split_whitespace() {
                            if !tok.is_empty() && !servers.iter().any(|s| s == tok) {
                                servers.push(tok.to_string());
                            }
                        }
                    }
                }
            }
        }
    }
    servers
}

/// Captures the current host routing/DNS baseline without modifying any system state.
pub fn capture_route_dns_baseline() -> RouteDnsBaseline {
    let v4_text = fs::read_to_string("/proc/net/route").unwrap_or_default();
    let v4_routes = parse_proc_net_route(&v4_text);
    let default_v4 = v4_routes
        .iter()
        .filter(|r| r.is_default() && (r.flags & 0x1) != 0)
        .min_by_key(|r| r.metric);
    let v6_text = fs::read_to_string("/proc/net/ipv6_route").unwrap_or_default();
    let default_v6_ifaces = parse_proc_net_ipv6_default_ifaces(&v6_text);
    let dns_servers = read_dns_servers();
    let p2p_subnet_collisions =
        detect_subnet_collisions(&v4_routes, Ipv4Addr::new(192, 168, 49, 0), 24, None);
    RouteDnsBaseline {
        default_v4_iface: default_v4.map(|r| r.iface.clone()),
        default_v4_gateway: default_v4.map(|r| r.gateway),
        default_v6_ifaces,
        dns_servers,
        p2p_subnet_collisions,
        pre_transfer_online: None,
    }
}

/// Compares live routing and DNS state against `baseline`.
pub fn check_continuity(
    baseline: &RouteDnsBaseline,
    p2p_ifname: Option<&str>,
) -> ContinuityCheckResult {
    let current = capture_route_dns_baseline();
    compare_baselines(baseline, &current, p2p_ifname)
}

/// Pure comparison of pre- and post-/mid-transfer baselines.
pub fn compare_baselines(
    baseline: &RouteDnsBaseline,
    current: &RouteDnsBaseline,
    p2p_ifname: Option<&str>,
) -> ContinuityCheckResult {
    let default_v4_unchanged = baseline.default_v4_iface == current.default_v4_iface
        && baseline.default_v4_gateway == current.default_v4_gateway;
    let default_v6_unchanged = baseline.default_v6_ifaces == current.default_v6_ifaces;
    let dns_unchanged = baseline.dns_servers == current.dns_servers;
    let p2p_hijacked_default_route = p2p_ifname.is_some_and(|ifname| {
        current.default_v4_iface.as_deref() == Some(ifname)
            || current.default_v6_ifaces.iter().any(|i| i == ifname)
    });
    let mut issues = Vec::new();
    if p2p_hijacked_default_route {
        issues.push("P2P interface became a default route".into());
    }
    if !default_v4_unchanged {
        issues.push(format!(
            "IPv4 default route changed ({:?}/{:?} -> {:?}/{:?})",
            baseline.default_v4_iface,
            baseline.default_v4_gateway,
            current.default_v4_iface,
            current.default_v4_gateway
        ));
    }
    if !default_v6_unchanged {
        issues.push(format!(
            "IPv6 default route interfaces changed ({:?} -> {:?})",
            baseline.default_v6_ifaces, current.default_v6_ifaces
        ));
    }
    if !dns_unchanged {
        issues.push(format!(
            "DNS servers changed ({:?} -> {:?})",
            baseline.dns_servers, current.dns_servers
        ));
    }
    ContinuityCheckResult {
        default_v4_unchanged,
        default_v6_unchanged,
        dns_unchanged,
        p2p_hijacked_default_route,
        issues,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_ROUTE: &str = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
wlp0s20f3\t00000000\t01401EAC\t0003\t0\t0\t600\t00000000\t0\t0\t0
br-7a487a1fde1c\t0030A8C0\t00000000\t0001\t0\t0\t0\t00F0FFFF\t0\t0\t0
wlp0s20f3\t00401EAC\t00000000\t0001\t0\t0\t600\t00E0FFFF\t0\t0\t0
";

    #[test]
    fn parses_proc_route_and_detects_docker_bridge_overlap() {
        let routes = parse_proc_net_route(SAMPLE_ROUTE);
        assert_eq!(routes.len(), 3);
        assert!(routes[0].is_default());
        assert_eq!(routes[0].gateway, Ipv4Addr::new(172, 30, 64, 1));
        assert_eq!(routes[1].destination, Ipv4Addr::new(192, 168, 48, 0));
        assert_eq!(routes[1].mask, Ipv4Addr::new(255, 255, 240, 0));

        // 192.168.48.0/20 contains 192.168.49.0/24 — exact overlap seen on real host.
        let collisions =
            detect_subnet_collisions(&routes, Ipv4Addr::new(192, 168, 49, 0), 24, None);
        assert_eq!(collisions, vec!["br-7a487a1fde1c (192.168.48.0/20)"]);
        // Non-overlapping subnet returns empty.
        assert!(
            detect_subnet_collisions(&routes, Ipv4Addr::new(192, 168, 200, 0), 24, None).is_empty()
        );
    }

    #[test]
    fn compares_baselines_and_flags_hijack() {
        let base = RouteDnsBaseline {
            default_v4_iface: Some("wlp0s20f3".into()),
            default_v4_gateway: Some(Ipv4Addr::new(172, 30, 64, 1)),
            default_v6_ifaces: vec![],
            dns_servers: vec!["127.0.0.53".into()],
            p2p_subnet_collisions: vec![],
            pre_transfer_online: Some(true),
        };
        let ok = compare_baselines(&base, &base, Some("p2p-wlp0s20-1"));
        assert!(ok.default_v4_unchanged && ok.dns_unchanged && !ok.p2p_hijacked_default_route);
        assert!(ok.issues.is_empty());

        let mut bad = base.clone();
        bad.default_v4_iface = Some("p2p-wlp0s20-1".into());
        bad.default_v4_gateway = Some(Ipv4Addr::new(192, 168, 49, 1));
        bad.dns_servers = vec!["192.168.49.1".into()];
        let res = compare_baselines(&base, &bad, Some("p2p-wlp0s20-1"));
        assert!(res.p2p_hijacked_default_route);
        assert!(!res.default_v4_unchanged);
        assert!(!res.dns_unchanged);
        assert_eq!(res.issues.len(), 3);
    }

    #[test]
    fn parses_ipv6_default_routes() {
        let sample = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 wlp0s20f3
fe800000000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 tailscale0
";
        assert_eq!(
            parse_proc_net_ipv6_default_ifaces(sample),
            vec!["wlp0s20f3".to_string()]
        );
    }
}
