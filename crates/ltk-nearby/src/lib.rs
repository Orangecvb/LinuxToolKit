//! Cross-vendor Mutual Transmission Alliance (MTA) protocol engine, capability probe,
//! transactional network recovery journal, and bounded streaming transfer core.
//!
//! Designed independently (GPL-3.0-only) without copying or linking any MITNC-1.1 sources.
//! Supports vivo/iQOO, OPPO/OnePlus/realme, Xiaomi/Redmi/POCO, Honor, Meizu, Lenovo, and
//! generic MTA v1/v2 peers.

pub mod band_policy;
pub mod ble;
pub mod ble_adv;
pub mod ble_client;
pub mod crypto;
pub mod error;
pub mod history;
pub mod net_health;
pub mod network;
pub mod probe;
pub mod protocol;
pub mod security;
pub mod service;
pub mod transfer;
pub mod transport;
pub mod vendor;
pub mod wifi_caps;
pub mod wifi_p2p;

pub use band_policy::{
    plan_band_candidates, BandCandidate, BandPlanRequest, ConcurrencyKind, P2pRole,
    PeerBandHistory, PeerBandRecord,
};
pub use ble::{scan_mta_peers, DiscoveredPeer};
pub use ble_adv::{
    decode_sd_ffff_name, encode_hex, encode_legacy_adv_data, encode_legacy_adv_payload,
    encode_legacy_scan_rsp, encode_sd_01ff, encode_sd_ffff, start_mta_advertiser,
    start_mta_advertiser_with_mode, AdvMode, AdvertiserHandle, IncomingP2pHandshake,
    UUID_MTA_SD_01FF, UUID_MTA_SD_FFFF,
};
pub use ble_client::{
    send_gatt_p2p_handshake, send_gatt_p2p_handshake_selected, OutgoingP2pHandshake,
    PeerGattStatus, PeerSelector,
};
pub use crypto::{
    generate_ephemeral_tls_identity, x509_fingerprint_sha256, BleEcdhKeypair, EphemeralTlsIdentity,
    MtaAesCtrCipher,
};
pub use error::{NearbyError, Result};
pub use history::{HistoryEntry, HistoryStore};
pub use net_health::{
    capture_route_dns_baseline, check_continuity, compare_baselines, detect_subnet_collisions,
    parse_proc_net_ipv6_default_ifaces, parse_proc_net_route, read_dns_servers,
    ContinuityCheckResult, Ipv4RouteEntry, RouteDnsBaseline,
};
pub use network::{
    ensure_network_risk_approved, JournalStore, NetworkBaseline, NetworkRollbackExecutor,
    NetworkTransactionJournal, OwnedResource, TxState,
};
pub use probe::{probe_hardware, BluetoothProbe, NearbyHardwareProbe, WifiProbe};
pub use protocol::{
    ControlMessage, FileDescriptor, MachineAction, SessionMachine, SessionState, TransferDirection,
    WireFrame, MAX_CONTROL_FRAME_BYTES, MAX_FILES_PER_REQUEST,
};
pub use security::{
    authorize_session_start, can_cache_as_trusted, evaluate_peer_identity, is_valid_sha256_hex,
    redact_mac, redact_path_for_history, PeerIdentityStatus, SessionBinding, SessionSecurityPolicy,
};
pub use service::{
    MtaProtocolAdapter, NearbyModule, NearbyService, NearbyStatusSnapshot, NAUTILUS_SCRIPT_NAME,
    NEARBY_MODULE_ID,
};
pub use transfer::{
    hash_file_streaming, receive_stream_atomic, receive_unknown_size_stream_atomic,
    validate_archive_expansion, validate_safe_filename, ReceiveTarget, ReceivedFileReceipt,
    TransferProgress,
};
pub use transport::{
    receive_from_p2p_sender, receive_from_p2p_sender_with_confirmation,
    receive_from_p2p_sender_with_progress, sanitize_zip_entry_name, stage_files_for_send,
    IncomingTransferOffer, MtaSenderServer, ReceiveOptions, ReceiveSessionOutcome, StagedSendFile,
    TlsPeerPolicy,
};
pub use vendor::{
    builtin_vendor_profiles, classify_mta_uuid, enabled_vendor_set, infer_vendor,
    parse_mta_6byte_service_uuid, MtaVendor, MtaVersion, ProtocolAdapter, ProtocolFamily,
    ReservedProtocolAdapter, VendorProfile, UUID_MTA_V1_ADV, UUID_MTA_V1_CHAR_P2P,
    UUID_MTA_V1_CHAR_STATUS, UUID_MTA_V1_GATT_SERVICE,
};
pub use wifi_caps::{
    chan_width_to_mhz, freq_to_channel, invalidate_wireless_caps_cache, is_allowed_p2p_go_freq,
    probe_wireless_caps, probe_wireless_caps_cached, ChannelInfo, IfaceCombination, RegRuleInfo,
    SystemWirelessCaps, WifiBand, WiphyCapabilities, WirelessIfaceInfo, ALLOWED_2G_FREQS_MHZ,
    ALLOWED_5G_NON_DFS_FREQS_MHZ,
};
pub use wifi_p2p::{
    capture_network_baseline, create_p2p_go_session, create_p2p_go_session_with_band,
    generate_ephemeral_psk, generate_ephemeral_ssid, join_p2p_go_session, ActiveP2pClientSession,
    ActiveP2pGoSession, HotspotBand, NetworkSessionOptions, MTA_AP_CHANNEL, MTA_AP_FREQ_MHZ,
};
