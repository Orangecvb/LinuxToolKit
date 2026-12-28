//! Core runtime primitives for LinuxToolKit.
//!
//! Provides XDG path resolution, versioned configuration with atomic writes
//! and schema migration, secret redaction, single-instance locking, module
//! lifecycle management, and bounded worker supervision.

pub mod backup;
pub mod config;
pub mod error;
pub mod module;
pub mod paths;
pub mod redaction;
pub mod safe_fs;
pub mod single_instance;
pub mod supervisor;

pub use backup::{
    create_backup, execute_data_removal, plan_data_removal, restore_backup, BackupFileEntry,
    BackupManifest, DataRemovalMode, DataRemovalPlan, RestoreConflictPolicy, RestoreReport,
};
pub use config::{
    validate_accelerator, AppConfig, AutomationConfig, ClipboardConfig, ConfigStore, GeneralConfig,
    IndependentNicPreference, KeepNetworkAuthorization, ModuleConfig, NearbyConfig, PrivacyConfig,
    TouchpadConfig, TransferPolicyMode, TrayConfig, TrustedDevice, CURRENT_SCHEMA_VERSION,
};
pub use error::{CoreError, Result};
pub use module::{
    CancellationSource, CancellationToken, Module, ModuleDescriptor, ModuleHealth, ModuleId,
    ModuleRegistry, ModuleSnapshot, ModuleState,
};
pub use paths::AppPaths;
pub use redaction::{redact_text, RedactingMakeWriter};
pub use safe_fs::{
    random_hex_id, read_file_bounded_nofollow, sha256_hex, write_atomic_private,
    write_atomic_private_file,
};
pub use single_instance::SingleInstanceLock;
pub use supervisor::{RestartPolicy, WorkerHandle, WorkerState, WorkerSupervisor};
