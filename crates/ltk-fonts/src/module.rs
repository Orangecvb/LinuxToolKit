//! LinuxToolKit module registration for system font management.

use ltk_core::error::{CoreError, Result};
use ltk_core::module::{BoxFuture, CancellationToken, Module, ModuleDescriptor, ModuleHealth};

/// Stable module identifier for the font management feature.
pub const FONTS_MODULE_ID: &str = "fonts.manager";

/// Stateless module wrapper exposing the font manager through the unified module registry.
#[derive(Debug, Default)]
pub struct FontsModule;

impl Module for FontsModule {
    fn descriptor(&self) -> ModuleDescriptor {
        ModuleDescriptor {
            id: FONTS_MODULE_ID.to_string(),
            display_name: "System fonts".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            dependencies: Vec::new(),
            permissions: vec![
                "user-fonts".to_string(),
                "gnome-gsettings".to_string(),
                "user-config".to_string(),
            ],
            timeout_ms: 5_000,
        }
    }

    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
        Box::pin(async move {
            if cancel.is_cancelled() {
                return Err(CoreError::ModuleFailure {
                    id: FONTS_MODULE_ID.to_string(),
                    action: "start".to_string(),
                    message: "font module start cancelled".to_string(),
                });
            }
            // Font operations are user-initiated; no background process or watcher is started
            // unless the user explicitly runs `settings fonts watch`.
            Ok(())
        })
    }

    fn stop(&self) -> BoxFuture<'_, Result<()>> {
        Box::pin(async { Ok(()) })
    }

    fn health(&self) -> BoxFuture<'_, ModuleHealth> {
        Box::pin(async {
            ModuleHealth {
                ok: true,
                message: "font module ready (explicit user apply required)".to_string(),
            }
        })
    }
}
