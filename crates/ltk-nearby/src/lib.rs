//! Cross-vendor Mutual Transmission Alliance (MTA) protocol engine, capability probe,
//! transactional network recovery journal, and bounded streaming transfer core.
//!
//! Designed independently (GPL-3.0-only) without copying or linking any MITNC-1.1 sources.
//! Supports vivo/iQOO, OPPO/OnePlus/realme, Xiaomi/Redmi/POCO, Honor, Meizu, Lenovo, and
//! generic MTA v1/v2 peers.

pub mod ble;
pub mod ble_adv;
pub mod error;
pub mod history;
pub mod network;
pub mod probe;
pub mod protocol;
pub mod security;
pub mod service;
pub mod transfer;
pub mod vendor;

pub use ble::{scan_mta_peers, DiscoveredPeer};
pub use ble_adv::{
    decode_sd_ffff_name, encode_hex, encode_legacy_adv_data, encode_legacy_scan_rsp,
    encode_sd_01ff, encode_sd_ffff, start_mta_advertiser, start_mta_advertiser_with_mode, AdvMode,
    AdvertiserHandle, IncomingP2pHandshake, UUID_MTA_SD_01FF, UUID_MTA_SD_FFFF,
};
pub use error::{NearbyError, Result};
pub use history::{HistoryEntry, HistoryStore};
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
    hash_file_streaming, receive_stream_atomic, validate_archive_expansion, validate_safe_filename,
    ReceiveTarget, ReceivedFileReceipt, TransferProgress,
};
pub use vendor::{
    builtin_vendor_profiles, classify_mta_uuid, enabled_vendor_set, infer_vendor, MtaVendor,
    MtaVersion, ProtocolAdapter, ProtocolFamily, ReservedProtocolAdapter, VendorProfile,
    UUID_MTA_V1_ADV, UUID_MTA_V1_CHAR_P2P, UUID_MTA_V1_CHAR_STATUS, UUID_MTA_V1_GATT_SERVICE,
};
