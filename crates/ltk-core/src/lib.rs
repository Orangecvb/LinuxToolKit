//! Core runtime primitives for LinuxToolKit.
//!
//! Provides XDG path resolution, versioned configuration with atomic writes
//! and schema migration, secret redaction, single-instance locking, module
//! lifecycle management, and bounded worker supervision.

pub mod config;
pub mod error;
pub mod module;
pub mod paths;
pub mod redaction;
pub mod single_instance;
pub mod supervisor;

pub use config::{
    AppConfig, ConfigStore, GeneralConfig, ModuleConfig, PrivacyConfig, CURRENT_SCHEMA_VERSION,
};
pub use error::{CoreError, Result};
pub use module::{
    CancellationToken, Module, ModuleDescriptor, ModuleHealth, ModuleId, ModuleRegistry,
    ModuleSnapshot, ModuleState,
};
pub use paths::AppPaths;
pub use redaction::{redact_text, RedactingMakeWriter};
pub use single_instance::SingleInstanceLock;
pub use supervisor::{RestartPolicy, WorkerHandle, WorkerState, WorkerSupervisor};
