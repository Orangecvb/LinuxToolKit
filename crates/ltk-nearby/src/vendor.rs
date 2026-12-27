//! Multi-vendor Mutual Transmission Alliance (MTA) registry and protocol adapter traits.
//!
//! Covers vivo/iQOO (OriginOS), OPPO/OnePlus/realme (ColorOS/OxygenOS/realme UI),
//! Xiaomi/Redmi/POCO (HyperOS/MIUI), Honor (MagicOS), Meizu (Flyme), Lenovo/Motorola,
//! and generic MTA v1/v2 peers. Reserved protocol adapter stubs exist for LocalSend,
//! Quick Share, and AirDrop without substituting for MTA.

use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

/// MTA v1 BLE advertising Service UUID (`0x3331`).
pub const UUID_MTA_V1_ADV: &str = "00003331-0000-1000-8000-008123456789";
/// Short 16-bit representation of the MTA v1 advertising UUID.
pub const UUID_MTA_V1_ADV_SHORT: &str = "3331";
/// MTA v1 GATT primary service UUID (`0x9955`).
pub const UUID_MTA_V1_GATT_SERVICE: &str = "00009955-0000-1000-8000-00805f9b34fb";
/// MTA v1 GATT `CHAR_STATUS` characteristic UUID (`0x9954`).
pub const UUID_MTA_V1_CHAR_STATUS: &str = "00009954-0000-1000-8000-00805f9b34fb";
/// MTA v1 GATT `CHAR_P2P` characteristic UUID (`0x9953`).
pub const UUID_MTA_V1_CHAR_P2P: &str = "00009953-0000-1000-8000-00805f9b34fb";
/// MTA v2 BLE Service Data UUID for identity/state payload (`0x3333`).
pub const UUID_MTA_V2_IDENTITY_SHORT: &str = "3333";
/// MTA v2 BLE Service Data UUID for device name / auxiliary payload (`0x3334`).
pub const UUID_MTA_V2_NAME_SHORT: &str = "3334";

/// Supported MTA protocol generation advertised or negotiated by a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MtaVersion {
    /// MTA v1 (`0x3331` adv + `0x9955`/`0x9954`/`0x9953` GATT + P2P HTTPS/WSS).
    V1,
    /// MTA v2 (`0x3333`/`0x3334` service data extensions + enhanced negotiation).
    V2,
}

/// Smartphone vendor ecosystems participating in (or compatible with) MTA.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MtaVendor {
    /// vivo (OriginOS).
    Vivo,
    /// iQOO (OriginOS).
    Iqoo,
    /// OPPO (ColorOS).
    Oppo,
    /// OnePlus (ColorOS / OxygenOS).
    #[serde(rename = "oneplus")]
    OnePlus,
    /// realme (realme UI).
    Realme,
    /// Xiaomi (HyperOS / MIUI).
    Xiaomi,
    /// Redmi (HyperOS / MIUI).
    Redmi,
    /// POCO (HyperOS / MIUI).
    Poco,
    /// Honor (MagicOS).
    Honor,
    /// Meizu (Flyme).
    Meizu,
    /// Lenovo / Motorola.
    Lenovo,
    /// Any other peer advertising standard MTA v1/v2 UUIDs.
    GenericMta,
}

impl MtaVendor {
    /// Stable lowercase configuration key matching `NearbyConfig::supported_vendors`.
    pub fn id(self) -> &'static str {
        match self {
            Self::Vivo => "vivo",
            Self::Iqoo => "iqoo",
            Self::Oppo => "oppo",
            Self::OnePlus => "oneplus",
            Self::Realme => "realme",
            Self::Xiaomi => "xiaomi",
            Self::Redmi => "redmi",
            Self::Poco => "poco",
            Self::Honor => "honor",
            Self::Meizu => "meizu",
            Self::Lenovo => "lenovo",
            Self::GenericMta => "generic_mta",
        }
    }

    /// Parses a vendor identifier string (case-insensitive).
    pub fn from_id(value: &str) -> Option<Self> {
        match value.trim().to_ascii_lowercase().as_str() {
            "vivo" => Some(Self::Vivo),
            "iqoo" => Some(Self::Iqoo),
            "oppo" => Some(Self::Oppo),
            "oneplus" | "one-plus" | "one_plus" => Some(Self::OnePlus),
            "realme" => Some(Self::Realme),
            "xiaomi" | "mi" => Some(Self::Xiaomi),
            "redmi" => Some(Self::Redmi),
            "poco" => Some(Self::Poco),
            "honor" => Some(Self::Honor),
            "meizu" => Some(Self::Meizu),
            "lenovo" | "motorola" | "moto" => Some(Self::Lenovo),
            "generic_mta" | "generic" | "mta" => Some(Self::GenericMta),
            _ => None,
        }
    }

    /// Returns all supported vendor profiles.
    pub fn all() -> &'static [Self] {
        &[
            Self::Vivo,
            Self::Iqoo,
            Self::Oppo,
            Self::OnePlus,
            Self::Realme,
            Self::Xiaomi,
            Self::Redmi,
            Self::Poco,
            Self::Honor,
            Self::Meizu,
            Self::Lenovo,
            Self::GenericMta,
        ]
    }
}

/// Describes protocol expectations and verification status for one MTA vendor ecosystem.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VendorProfile {
    /// Vendor identifier.
    pub vendor: MtaVendor,
    /// Human-readable brand & OS label.
    pub display_name: String,
    /// Expected native OS share sheet name.
    pub share_brand: String,
    /// Supported MTA protocol versions for this ecosystem.
    pub mta_versions: Vec<MtaVersion>,
    /// BLE service UUID prefixes/identifiers checked during discovery.
    pub ble_service_hints: Vec<String>,
    /// Real-device verification status (never falsely claimed).
    pub verification_status: String,
    /// Interoperability note.
    pub note: String,
}

/// Returns the built-in multi-vendor MTA profile table.
pub fn builtin_vendor_profiles() -> Vec<VendorProfile> {
    vec![
        VendorProfile {
            vendor: MtaVendor::Vivo,
            display_name: "vivo (OriginOS)".into(),
            share_brand: "vivo 互传".into(),
            mta_versions: vec![MtaVersion::V1, MtaVersion::V2],
            ble_service_hints: vec![
                UUID_MTA_V1_ADV_SHORT.into(),
                UUID_MTA_V2_IDENTITY_SHORT.into(),
            ],
            verification_status: "pending_live_phone_test (target: vivo X100s / OriginOS 7)".into(),
            note:
                "Primary P8/P9 hardware acceptance target; supports MTA discovery & state machine"
                    .into(),
        },
        VendorProfile {
            vendor: MtaVendor::Iqoo,
            display_name: "iQOO (OriginOS)".into(),
            share_brand: "vivo 互传".into(),
            mta_versions: vec![MtaVersion::V1, MtaVersion::V2],
            ble_service_hints: vec![
                UUID_MTA_V1_ADV_SHORT.into(),
                UUID_MTA_V2_IDENTITY_SHORT.into(),
            ],
            verification_status: "untested_hardware".into(),
            note: "Shares OriginOS MTA stack with vivo".into(),
        },
        VendorProfile {
            vendor: MtaVendor::Oppo,
            display_name: "OPPO (ColorOS)".into(),
            share_brand: "OPPO 互传".into(),
            mta_versions: vec![MtaVersion::V1, MtaVersion::V2],
            ble_service_hints: vec![
                UUID_MTA_V1_ADV_SHORT.into(),
                UUID_MTA_V2_IDENTITY_SHORT.into(),
                UUID_MTA_V2_NAME_SHORT.into(),
            ],
            verification_status: "untested_hardware".into(),
            note: "Supports MTA v1 0x3331 and v2 0x3333/0x3334 advertisement matching".into(),
        },
        VendorProfile {
            vendor: MtaVendor::OnePlus,
            display_name: "OnePlus (ColorOS / OxygenOS)".into(),
            share_brand: "一加互传".into(),
            mta_versions: vec![MtaVersion::V1, MtaVersion::V2],
            ble_service_hints: vec![
                UUID_MTA_V1_ADV_SHORT.into(),
                UUID_MTA_V2_IDENTITY_SHORT.into(),
                UUID_MTA_V2_NAME_SHORT.into(),
            ],
            verification_status: "untested_hardware".into(),
            note: "Uses ColorOS MTA discovery format".into(),
        },
        VendorProfile {
            vendor: MtaVendor::Realme,
            display_name: "realme (realme UI)".into(),
            share_brand: "realme 互传".into(),
            mta_versions: vec![MtaVersion::V1, MtaVersion::V2],
            ble_service_hints: vec![
                UUID_MTA_V1_ADV_SHORT.into(),
                UUID_MTA_V2_IDENTITY_SHORT.into(),
                UUID_MTA_V2_NAME_SHORT.into(),
            ],
            verification_status: "untested_hardware".into(),
            note: "Uses ColorOS MTA discovery format".into(),
        },
        VendorProfile {
            vendor: MtaVendor::Xiaomi,
            display_name: "Xiaomi (HyperOS / MIUI)".into(),
            share_brand: "小米互传".into(),
            mta_versions: vec![MtaVersion::V1, MtaVersion::V2],
            ble_service_hints: vec![
                UUID_MTA_V1_ADV_SHORT.into(),
                UUID_MTA_V1_GATT_SERVICE.into(),
            ],
            verification_status: "untested_hardware".into(),
            note: "MTA founding member; HyperOS variations may require live capture tuning".into(),
        },
        VendorProfile {
            vendor: MtaVendor::Redmi,
            display_name: "Redmi (HyperOS / MIUI)".into(),
            share_brand: "小米互传".into(),
            mta_versions: vec![MtaVersion::V1, MtaVersion::V2],
            ble_service_hints: vec![
                UUID_MTA_V1_ADV_SHORT.into(),
                UUID_MTA_V1_GATT_SERVICE.into(),
            ],
            verification_status: "untested_hardware".into(),
            note: "Shares HyperOS/MIUI MTA stack with Xiaomi".into(),
        },
        VendorProfile {
            vendor: MtaVendor::Poco,
            display_name: "POCO (HyperOS / MIUI)".into(),
            share_brand: "小米互传".into(),
            mta_versions: vec![MtaVersion::V1, MtaVersion::V2],
            ble_service_hints: vec![
                UUID_MTA_V1_ADV_SHORT.into(),
                UUID_MTA_V1_GATT_SERVICE.into(),
            ],
            verification_status: "untested_hardware".into(),
            note: "Shares HyperOS/MIUI MTA stack with Xiaomi".into(),
        },
        VendorProfile {
            vendor: MtaVendor::Honor,
            display_name: "Honor (MagicOS)".into(),
            share_brand: "荣耀分享".into(),
            mta_versions: vec![MtaVersion::V1, MtaVersion::V2],
            ble_service_hints: vec![
                UUID_MTA_V1_ADV_SHORT.into(),
                UUID_MTA_V2_IDENTITY_SHORT.into(),
            ],
            verification_status: "untested_hardware".into(),
            note: "MTA ecosystem compatibility profile; verify on MagicOS device".into(),
        },
        VendorProfile {
            vendor: MtaVendor::Meizu,
            display_name: "Meizu (Flyme)".into(),
            share_brand: "魅族互传".into(),
            mta_versions: vec![MtaVersion::V1],
            ble_service_hints: vec![UUID_MTA_V1_ADV_SHORT.into()],
            verification_status: "untested_hardware".into(),
            note: "Legacy MTA v1 alliance member".into(),
        },
        VendorProfile {
            vendor: MtaVendor::Lenovo,
            display_name: "Lenovo / Motorola".into(),
            share_brand: "互传联盟".into(),
            mta_versions: vec![MtaVersion::V1],
            ble_service_hints: vec![UUID_MTA_V1_ADV_SHORT.into()],
            verification_status: "untested_hardware".into(),
            note: "MTA alliance member".into(),
        },
        VendorProfile {
            vendor: MtaVendor::GenericMta,
            display_name: "Generic MTA Peer".into(),
            share_brand: "MTA".into(),
            mta_versions: vec![MtaVersion::V1, MtaVersion::V2],
            ble_service_hints: vec![
                UUID_MTA_V1_ADV_SHORT.into(),
                UUID_MTA_V1_GATT_SERVICE.into(),
                UUID_MTA_V2_IDENTITY_SHORT.into(),
                UUID_MTA_V2_NAME_SHORT.into(),
            ],
            verification_status: "protocol_fallback".into(),
            note:
                "Accepts any peer advertising standard MTA UUIDs even when brand label is unknown"
                    .into(),
        },
    ]
}

/// Parses an MTA v1 6-byte `ServiceData` 16-bit UUID (`0000XXYY-0000-1000-8000-00805f9b34fb`).
///
/// Matches the public MTA wire encoding documented in MIT CatShare (`ShareActivity.kt` / `DeviceUtils.kt`):
/// - `XX` bit 0 indicates 5 GHz Wi-Fi Direct support (`0x01`, `0x03`, `0x07`, etc.)
/// - `YY` encodes the vendor brand ID (`10..=19` OPPO / `11` realme, `20..=29` vivo,
///   `30..=39` Xiaomi, `41..=45` OnePlus, `50..=59` Meizu, `100..=109` Lenovo, `0xff` generic).
pub fn parse_mta_6byte_service_uuid(uuid: &str) -> Option<(bool, MtaVendor)> {
    let lower = uuid.trim().to_ascii_lowercase();
    let short_hex = if lower.len() == 36
        && lower.starts_with("0000")
        && lower.ends_with("-0000-1000-8000-00805f9b34fb")
    {
        &lower[4..8]
    } else if lower.len() == 4 {
        lower.as_str()
    } else {
        return None;
    };
    let val = u16::from_str_radix(short_hex, 16).ok()?;
    let flags_byte = (val >> 8) as u8;
    let brand_byte = (val & 0xff) as u8;
    let supports_5ghz = (flags_byte & 0x01) != 0;
    let vendor = match brand_byte {
        11 => MtaVendor::Realme,
        10..=19 => MtaVendor::Oppo,
        20..=29 => MtaVendor::Vivo,
        30..=39 => MtaVendor::Xiaomi,
        41..=45 => MtaVendor::OnePlus,
        50..=59 => MtaVendor::Meizu,
        100..=109 => MtaVendor::Lenovo,
        70..=75 | 0xff => MtaVendor::GenericMta,
        _ => return None,
    };
    Some((supports_5ghz, vendor))
}

/// Checks whether a normalized UUID string matches an MTA v1 or v2 service hint.
pub fn classify_mta_uuid(uuid: &str) -> Option<MtaVersion> {
    let lower = uuid.trim().to_ascii_lowercase();
    if lower == UUID_MTA_V1_ADV
        || lower == UUID_MTA_V1_GATT_SERVICE
        || lower == UUID_MTA_V1_CHAR_STATUS
        || lower == UUID_MTA_V1_CHAR_P2P
        || lower.starts_with("00003331-")
        || lower.starts_with("00009955-")
        || lower == "0x3331"
        || lower == "3331"
        || lower == "0x9955"
        || lower == "9955"
    {
        return Some(MtaVersion::V1);
    }
    if lower.starts_with("00003333-")
        || lower.starts_with("00003334-")
        || lower == "0x3333"
        || lower == "3333"
        || lower == "0x3334"
        || lower == "3334"
    {
        return Some(MtaVersion::V2);
    }
    None
}

/// Infers the most likely [`MtaVendor`] from a device display name and advertised UUIDs.
///
/// Falls back cleanly to [`MtaVendor::GenericMta`] when a device matches MTA UUIDs without a
/// recognizable brand substring (never filters out non-vivo brands).
pub fn infer_vendor(device_name: Option<&str>, model_hint: Option<&str>) -> MtaVendor {
    let combined =
        format!("{} {}", device_name.unwrap_or(""), model_hint.unwrap_or("")).to_ascii_lowercase();

    if combined.contains("iqoo") {
        MtaVendor::Iqoo
    } else if combined.contains("vivo")
        || combined.contains("x100s")
        || combined.contains("originos")
    {
        MtaVendor::Vivo
    } else if combined.contains("oneplus") || combined.contains("一加") {
        MtaVendor::OnePlus
    } else if combined.contains("realme") || combined.contains("真我") {
        MtaVendor::Realme
    } else if combined.contains("oppo")
        || combined.contains("coloros")
        || combined.contains("find x")
    {
        MtaVendor::Oppo
    } else if combined.contains("redmi") || combined.contains("红米") {
        MtaVendor::Redmi
    } else if combined.contains("poco") {
        MtaVendor::Poco
    } else if combined.contains("xiaomi")
        || combined.contains("hyperos")
        || combined.contains("小米")
    {
        MtaVendor::Xiaomi
    } else if combined.contains("honor")
        || combined.contains("magicos")
        || combined.contains("荣耀")
    {
        MtaVendor::Honor
    } else if combined.contains("meizu") || combined.contains("flyme") || combined.contains("魅族")
    {
        MtaVendor::Meizu
    } else if combined.contains("lenovo")
        || combined.contains("motorola")
        || combined.contains("moto ")
    {
        MtaVendor::Lenovo
    } else {
        MtaVendor::GenericMta
    }
}

/// Filters enabled vendor identifiers from configuration against the known profile set.
pub fn enabled_vendor_set(configured: &[String]) -> BTreeSet<MtaVendor> {
    if configured.is_empty() {
        return MtaVendor::all().iter().copied().collect();
    }
    let mut set = BTreeSet::new();
    for raw in configured {
        if let Some(vendor) = MtaVendor::from_id(raw) {
            set.insert(vendor);
        }
    }
    if set.is_empty() {
        set.insert(MtaVendor::GenericMta);
    }
    set
}

/// High-level protocol family tag for future adapter extensibility (`P8-T02-R03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtocolFamily {
    /// Active Mutual Transmission Alliance protocol (vivo, OPPO, Xiaomi, etc.).
    Mta,
    /// Reserved stub — must never substitute for MTA.
    LocalSendReserved,
    /// Reserved stub — must never substitute for MTA.
    QuickShareReserved,
    /// Reserved stub — must never substitute for MTA.
    AirDropReserved,
}

/// Extensible trait separating protocol adapters from core daemon orchestration (`P8-T02-R03`).
pub trait ProtocolAdapter: Send + Sync {
    /// Protocol family identifier.
    fn family(&self) -> ProtocolFamily;
    /// Short adapter name.
    fn name(&self) -> &'static str;
    /// Whether this adapter is implemented and active (reserved stubs return `false`).
    fn is_implemented(&self) -> bool;
    /// Lists supported vendor ecosystems.
    fn supported_vendors(&self) -> Vec<MtaVendor>;
}

/// Metadata-only reserved adapter descriptor (LocalSend / Quick Share / AirDrop).
#[derive(Debug, Clone)]
pub struct ReservedProtocolAdapter {
    family: ProtocolFamily,
    name: &'static str,
}

impl ReservedProtocolAdapter {
    /// Creates a reserved LocalSend adapter placeholder.
    pub fn localsend() -> Self {
        Self {
            family: ProtocolFamily::LocalSendReserved,
            name: "localsend (reserved)",
        }
    }

    /// Creates a reserved Quick Share adapter placeholder.
    pub fn quick_share() -> Self {
        Self {
            family: ProtocolFamily::QuickShareReserved,
            name: "quick_share (reserved)",
        }
    }

    /// Creates a reserved AirDrop adapter placeholder.
    pub fn airdrop() -> Self {
        Self {
            family: ProtocolFamily::AirDropReserved,
            name: "airdrop (reserved)",
        }
    }
}

impl ProtocolAdapter for ReservedProtocolAdapter {
    fn family(&self) -> ProtocolFamily {
        self.family
    }

    fn name(&self) -> &'static str {
        self.name
    }

    fn is_implemented(&self) -> bool {
        false
    }

    fn supported_vendors(&self) -> Vec<MtaVendor> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_multi_vendor_mta_uuids_and_brands() {
        assert_eq!(classify_mta_uuid(UUID_MTA_V1_ADV), Some(MtaVersion::V1));
        assert_eq!(
            classify_mta_uuid(UUID_MTA_V1_GATT_SERVICE),
            Some(MtaVersion::V1)
        );
        assert_eq!(
            classify_mta_uuid("00003333-0000-1000-8000-00805f9b34fb"),
            Some(MtaVersion::V2)
        );
        assert_eq!(classify_mta_uuid("3334"), Some(MtaVersion::V2));
        assert_eq!(
            classify_mta_uuid("00001800-0000-1000-8000-00805f9b34fb"),
            None
        );

        assert_eq!(infer_vendor(Some("vivo X100s"), None), MtaVendor::Vivo);
        assert_eq!(infer_vendor(Some("OPPO Find X8"), None), MtaVendor::Oppo);
        assert_eq!(infer_vendor(Some("OnePlus 13"), None), MtaVendor::OnePlus);
        assert_eq!(infer_vendor(Some("realme GT7"), None), MtaVendor::Realme);
        assert_eq!(infer_vendor(Some("Xiaomi 15"), None), MtaVendor::Xiaomi);
        assert_eq!(infer_vendor(Some("Honor Magic7"), None), MtaVendor::Honor);
        assert_eq!(
            infer_vendor(Some("Unknown Phone"), None),
            MtaVendor::GenericMta
        );

        assert_eq!(
            parse_mta_6byte_service_uuid("00000314-0000-1000-8000-00805f9b34fb"),
            Some((true, MtaVendor::Vivo))
        );
        assert_eq!(
            parse_mta_6byte_service_uuid("00000714-0000-1000-8000-00805f9b34fb"),
            Some((true, MtaVendor::Vivo))
        );
        assert_eq!(
            parse_mta_6byte_service_uuid("0000010a-0000-1000-8000-00805f9b34fb"),
            Some((true, MtaVendor::Oppo))
        );
        assert_eq!(
            parse_mta_6byte_service_uuid("0000010b-0000-1000-8000-00805f9b34fb"),
            Some((true, MtaVendor::Realme))
        );
        assert_eq!(
            parse_mta_6byte_service_uuid("0000011e-0000-1000-8000-00805f9b34fb"),
            Some((true, MtaVendor::Xiaomi))
        );
        assert_eq!(
            parse_mta_6byte_service_uuid("00000129-0000-1000-8000-00805f9b34fb"),
            Some((true, MtaVendor::OnePlus))
        );
        assert_eq!(
            parse_mta_6byte_service_uuid("000001ff-0000-1000-8000-00805f9b34fb"),
            Some((true, MtaVendor::GenericMta))
        );
        assert_eq!(
            parse_mta_6byte_service_uuid("00001800-0000-1000-8000-00805f9b34fb"),
            None
        );
    }

    #[test]
    fn reserved_adapters_never_claim_to_be_implemented() {
        assert!(!ReservedProtocolAdapter::localsend().is_implemented());
        assert!(!ReservedProtocolAdapter::quick_share().is_implemented());
        assert!(!ReservedProtocolAdapter::airdrop().is_implemented());
    }
}
