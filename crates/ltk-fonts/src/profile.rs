//! Profile-scoped font operations shared by the CLI and graphical settings.
use crate::import::RemoveResult;
use crate::{
    combined_status, refresh_fontconfig_cache, restore_external_width_rule,
    takeover_external_width_rule, xdg_config_home, AdvancedStatus, FontError, FontStore,
    FontconfigWidthManager, FontsWidthScope, GtkCssManager, GtkCssStatus, ImportResult,
    ImportedFont, RestoreTakeoverResult, Result, TakeoverResult, WidthStatus,
    MAX_LETTER_SPACING_TENTHS, MIN_WIDTH_PERCENT,
};
use ltk_core::{config::FontsConfig, AppPaths, ConfigStore, SingleInstanceLock};
use std::path::{Path, PathBuf};

/// Requested Fontconfig horizontal width configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WidthRequest {
    /// Horizontal scale percentage (`50..=100`; `100` removes the managed file).
    pub percent: u8,
    /// Scope of the managed rule (`global` or `families`).
    pub scope: FontsWidthScope,
    /// Target font family names when `scope == FontsWidthScope::Families`.
    pub families: Vec<String>,
}

/// Font operations for a resolved installation or portable profile.
pub struct FontProfile<'a> {
    paths: &'a AppPaths,
    config: ConfigStore,
}

/// Result of explicitly applying one or both managed advanced settings.
pub struct AdvancedUpdate {
    /// Updated GTK status when letter spacing was included.
    pub gtk: Option<GtkCssStatus>,
    /// Updated Fontconfig status when width was included.
    pub fontconfig: Option<WidthStatus>,
    /// Fontconfig cache refresh completed for a system width change.
    pub cache_refreshed: bool,
    /// Error message when `fc-cache` failed (absent on success or when not run).
    pub cache_error: Option<String>,
}

impl<'a> FontProfile<'a> {
    /// Uses the supplied paths and application config file.
    pub fn new(paths: &'a AppPaths, config_file: &Path) -> Self {
        Self {
            paths,
            config: ConfigStore::new(config_file),
        }
    }

    /// Reads the profile's font settings.
    pub fn settings(&self) -> Result<FontsConfig> {
        Ok(self.config.load().map_err(io_error)?.config.fonts)
    }

    fn require_enabled(&self) -> Result<()> {
        if self.settings()?.enabled {
            Ok(())
        } else {
            Err(FontError::Disabled)
        }
    }

    /// Resolves the import directory, respecting portable profiles.
    pub fn store(&self) -> Result<FontStore> {
        if self.paths.portable {
            Ok(
                FontStore::new(self.paths.data_dir.join("fonts").join("linuxtoolkit"))
                    .with_cache_home(self.paths.cache_dir.clone()),
            )
        } else {
            FontStore::system()
        }
    }

    /// Lists only fonts installed through LinuxToolKit.
    pub fn imported(&self) -> Result<Vec<ImportedFont>> {
        self.store()?.list()
    }

    /// Validates and imports a font into the selected user or portable store.
    pub fn import(&self, path: &Path) -> Result<ImportResult> {
        self.require_enabled()?;
        self.store()?.import(path)
    }

    /// Removes a verified manifest entry by name or hash.
    pub fn remove(&self, selector: &str) -> Result<RemoveResult> {
        self.require_enabled()?;
        self.store()?.remove(selector)
    }

    fn config_home(&self) -> Result<PathBuf> {
        if self.paths.portable {
            Ok(self.paths.data_dir.join("font-xdg-config"))
        } else {
            xdg_config_home()
        }
    }

    fn acquire_advanced_lock(&self) -> Result<SingleInstanceLock> {
        SingleInstanceLock::acquire(self.paths.runtime_dir.join("font-advanced.lock")).map_err(
            |error| match error {
                ltk_core::CoreError::AlreadyRunning { .. } => FontError::Conflict(
                    "another advanced font configuration change is already in progress".into(),
                ),
                other => FontError::Io(other.to_string()),
            },
        )
    }

    /// Reads the current managed settings and detects foreign or damaged files.
    pub fn advanced_status(&self) -> Result<AdvancedStatus> {
        combined_status(&self.config_home()?)
    }

    /// Transactionally takes over a simple external Fontconfig width rule under `font-advanced.lock`.
    ///
    /// Requires explicit user confirmation (`confirmed == true`), checks that the font module is
    /// enabled, verifies `expected_sha256`, persists the migrated state into `config.toml`, and
    /// restores the original rule if saving `config.toml` fails.
    pub fn takeover_external_width(
        &self,
        filename: &str,
        expected_sha256: &str,
        confirmed: bool,
    ) -> Result<TakeoverResult> {
        if !confirmed {
            return Err(FontError::Invalid(
                "explicit confirmation is required to take over an external width rule".into(),
            ));
        }
        let _lock = self.acquire_advanced_lock()?;
        let mut config = self.config.load().map_err(io_error)?.config;
        if !config.fonts.enabled {
            return Err(FontError::Disabled);
        }
        let home = self.config_home()?;
        let taken = takeover_external_width_rule(&home, filename, Some(expected_sha256))?;
        config.fonts.width_percent = taken.status.width_percent;
        config.fonts.width_scope = taken.status.scope;
        config.fonts.width_families = taken.status.families.clone();
        if let Err(err) = self.config.save(&config) {
            return match restore_external_width_rule(&home, filename) {
                Ok(_) => Err(io_error(err)),
                Err(rb_err) => Err(FontError::Conflict(format!("{err}; rollback: {rb_err}"))),
            };
        }
        Ok(taken)
    }

    /// Restores a previously taken-over external Fontconfig width rule under `font-advanced.lock`
    /// and synchronizes `config.toml` with the resulting managed width state.
    pub fn restore_external_width(&self, filename: &str) -> Result<RestoreTakeoverResult> {
        let _lock = self.acquire_advanced_lock()?;
        let mut config = self.config.load().map_err(io_error)?.config;
        let home = self.config_home()?;
        let restored = restore_external_width_rule(&home, filename)?;
        config.fonts.width_percent = restored.status.width_percent;
        config.fonts.width_scope = restored.status.scope;
        config.fonts.width_families = restored.status.families.clone();
        self.config.save(&config).map_err(io_error)?;
        Ok(restored)
    }

    /// Resets both managed advanced font mechanisms under `font-advanced.lock` and clears the
    /// recorded advanced fields in `config.toml`.
    pub fn reset_advanced(&self) -> Result<AdvancedStatus> {
        let _lock = self.acquire_advanced_lock()?;
        let mut config = self.config.load().map_err(io_error)?.config;
        let home = self.config_home()?;
        let status = crate::advanced::reset_advanced(&home)?;
        config.fonts.letter_spacing_tenths_px = 0;
        config.fonts.width_percent = 100;
        config.fonts.width_scope = FontsWidthScope::Global;
        config.fonts.width_families = Vec::new();
        self.config.save(&config).map_err(io_error)?;
        Ok(status)
    }

    /// Applies the requested managed values and records them in the profile.
    ///
    /// An editor may supply the managed status it loaded to detect intervening
    /// changes. Passing 0 for spacing or 100 for width removes the managed setting.
    pub fn apply_advanced(
        &self,
        spacing: Option<u16>,
        width: Option<u8>,
        baseline: Option<&AdvancedStatus>,
    ) -> Result<AdvancedUpdate> {
        let width_req = width.map(|percent| WidthRequest {
            percent,
            scope: FontsWidthScope::Global,
            families: Vec::new(),
        });
        self.apply_advanced_scoped(spacing, width_req.as_ref(), baseline)
    }

    /// Applies managed letter spacing and/or scoped horizontal width scaling with rollback.
    pub fn apply_advanced_scoped(
        &self,
        spacing: Option<u16>,
        width: Option<&WidthRequest>,
        baseline: Option<&AdvancedStatus>,
    ) -> Result<AdvancedUpdate> {
        if spacing.is_none() && width.is_none() {
            return Err(FontError::Invalid(
                "no advanced font changes requested".into(),
            ));
        }
        if spacing.is_some_and(|n| n > MAX_LETTER_SPACING_TENTHS)
            || width.is_some_and(|w| !(MIN_WIDTH_PERCENT..=100).contains(&w.percent))
        {
            return Err(FontError::Invalid(
                "advanced font values are out of range".into(),
            ));
        }
        let normalized_families = if let Some(req) = width {
            if req.percent < 100 && req.scope == FontsWidthScope::Families {
                let list = ltk_core::config::normalize_width_families(&req.families)
                    .map_err(|e| FontError::Invalid(e.to_string()))?;
                if list.is_empty() {
                    return Err(FontError::Invalid(
                        "at least one font family is required for family-scoped width scaling"
                            .into(),
                    ));
                }
                list
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        let _lock = self.acquire_advanced_lock()?;
        let mut config = self.config.load().map_err(io_error)?.config;
        if !config.fonts.enabled {
            return Err(FontError::Disabled);
        }
        let home = self.config_home()?;
        let gtk = GtkCssManager::new(home.clone());
        let fontconfig = FontconfigWidthManager::new(home);
        let inspected_gtk = spacing.map(|_| gtk.inspect()).transpose()?;
        let (old_gtk, gtk_structural_conflict) = match inspected_gtk {
            Some((status, structural)) => (Some(status), structural),
            None => (None, false),
        };
        let old_width = width.map(|_| fontconfig.status()).transpose()?;
        let is_reset_gtk = spacing == Some(0) && width.is_none_or(|w| w.percent == 100);
        if gtk_structural_conflict
            || old_gtk.as_ref().is_some_and(|s| {
                (!is_reset_gtk && s.conflict)
                    || baseline.is_some_and(|b| {
                        b.gtk.letter_spacing_tenths_px != s.letter_spacing_tenths_px
                    })
            })
            || old_width.as_ref().is_some_and(|s| {
                s.conflict
                    || baseline.is_some_and(|b| {
                        b.fontconfig.width_percent != s.width_percent
                            || b.fontconfig.scope != s.scope
                            || b.fontconfig.families != s.families
                    })
            })
        {
            return Err(FontError::Conflict(
                "managed font settings changed; reload before applying".into(),
            ));
        }

        let mut gtk_written = None;
        let mut width_written = None;
        let result = (|| {
            if let Some(n) = spacing {
                gtk_written = Some(gtk.apply_letter_spacing(n)?);
                config.fonts.letter_spacing_tenths_px = n;
            }
            if let Some(req) = width {
                width_written =
                    Some(fontconfig.apply_scoped(req.percent, req.scope, &normalized_families)?);
                config.fonts.width_percent = req.percent;
                config.fonts.width_scope = if req.percent < 100 {
                    req.scope
                } else {
                    FontsWidthScope::Global
                };
                config.fonts.width_families = if req.percent < 100 {
                    normalized_families.clone()
                } else {
                    Vec::new()
                };
            }
            self.config.save(&config).map_err(io_error)
        })();
        if let Err(error) = result {
            let mut rollback_errors = Vec::new();
            if let (Some(written), Some(original)) = (&width_written, old_width) {
                match fontconfig.status() {
                    Ok(current) if current == *written => {
                        if let Err(err) = fontconfig.apply_scoped(
                            original.width_percent,
                            original.scope,
                            &original.families,
                        ) {
                            rollback_errors.push(err.to_string());
                        }
                    }
                    Ok(_) => {
                        rollback_errors.push("managed font width changed during rollback".into())
                    }
                    Err(err) => rollback_errors.push(err.to_string()),
                }
            }
            if let (Some(written), Some(original)) = (&gtk_written, old_gtk) {
                match gtk.status() {
                    Ok(current) if current == *written => {
                        if original.conflict {
                            rollback_errors.push(
                                "cannot automatically restore divergent GTK spacing blocks".into(),
                            );
                        } else if let Err(err) = gtk.restore_letter_spacing(&original) {
                            rollback_errors.push(err.to_string());
                        }
                    }
                    Ok(_) => {
                        rollback_errors.push("managed GTK spacing changed during rollback".into())
                    }
                    Err(err) => rollback_errors.push(err.to_string()),
                }
            }
            if rollback_errors.is_empty() {
                return Err(error);
            }
            return Err(FontError::Conflict(format!(
                "{error}; rollback: {}",
                rollback_errors.join("; ")
            )));
        }

        let (cache_refreshed, cache_error) = if width.is_some() && !self.paths.portable {
            match refresh_fontconfig_cache() {
                Ok(()) => (true, None),
                Err(err) => (false, Some(err.to_string())),
            }
        } else {
            (false, None)
        };
        Ok(AdvancedUpdate {
            gtk: gtk_written,
            fontconfig: width_written,
            cache_refreshed,
            cache_error,
        })
    }
}

fn io_error(error: ltk_core::CoreError) -> FontError {
    FontError::Io(error.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn reset_clears_divergent_gtk_spacing_but_rejects_malformed_markers() {
        let root = std::env::temp_dir().join(format!(
            "ltk-fonts-profile-{}-{}",
            std::process::id(),
            ltk_core::random_hex_id().unwrap_or_else(|_| "0".into())
        ));
        let mut paths = AppPaths::from_root(&root);
        paths.portable = true;
        let config_path = paths.config_file();
        let store = ConfigStore::new(&config_path);
        let mut cfg = ltk_core::AppConfig::default();
        cfg.fonts.enabled = true;
        assert!(store.save(&cfg).is_ok());

        let profile = FontProfile::new(&paths, &config_path);
        let home = paths.data_dir.join("font-xdg-config");
        let gtk = GtkCssManager::new(home);
        assert!(gtk.apply_letter_spacing(5).is_ok());
        let gtk4 = fs::read_to_string(gtk.gtk4_path()).unwrap_or_default();
        assert!(fs::write(gtk.gtk4_path(), gtk4.replace("0.5px", "2px")).is_ok());
        assert!(gtk.status().is_ok_and(|s| s.conflict));

        // Resetting must succeed for divergent well-formed managed blocks.
        let cleared = profile.apply_advanced(Some(0), Some(100), None);
        assert!(cleared.is_ok());
        assert!(gtk
            .status()
            .is_ok_and(|s| !s.conflict && s.letter_spacing_tenths_px == 0));

        // Malformed markers must still be rejected even during reset.
        assert!(fs::write(
            gtk.gtk3_path(),
            format!("{}\nbroken\n", crate::GTK_BLOCK_START)
        )
        .is_ok());
        assert!(matches!(
            profile.apply_advanced(Some(0), Some(100), None),
            Err(FontError::Conflict(_))
        ));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn family_scoped_width_persists_and_checks_baseline_drift() {
        let root = std::env::temp_dir().join(format!(
            "ltk-fonts-scope-{}-{}",
            std::process::id(),
            ltk_core::random_hex_id().unwrap_or_else(|_| "0".into())
        ));
        let mut paths = AppPaths::from_root(&root);
        paths.portable = true;
        let config_path = paths.config_file();
        let store = ConfigStore::new(&config_path);
        let mut cfg = ltk_core::AppConfig::default();
        cfg.fonts.enabled = true;
        assert!(store.save(&cfg).is_ok());

        let profile = FontProfile::new(&paths, &config_path);
        let baseline = match profile.advanced_status() {
            Ok(s) => s,
            Err(e) => panic!("status: {e}"),
        };
        let req = WidthRequest {
            percent: 90,
            scope: FontsWidthScope::Families,
            families: vec!["Microsoft YaHei".into()],
        };
        assert!(profile
            .apply_advanced_scoped(None, Some(&req), Some(&baseline))
            .is_ok());
        let saved = match profile.settings() {
            Ok(s) => s,
            Err(e) => panic!("settings: {e}"),
        };
        assert_eq!(saved.width_percent, 90);
        assert_eq!(saved.width_scope, FontsWidthScope::Families);
        assert_eq!(saved.width_families, vec!["Microsoft YaHei".to_string()]);

        // Stale baseline must be rejected.
        let global_req = WidthRequest {
            percent: 90,
            scope: FontsWidthScope::Global,
            families: Vec::new(),
        };
        assert!(matches!(
            profile.apply_advanced_scoped(None, Some(&global_req), Some(&baseline)),
            Err(FontError::Conflict(_))
        ));

        // Resetting clears the file and reverts config scope to default.
        let reset_req = WidthRequest {
            percent: 100,
            scope: FontsWidthScope::Global,
            families: Vec::new(),
        };
        assert!(profile
            .apply_advanced_scoped(None, Some(&reset_req), None)
            .is_ok());
        let after = match profile.settings() {
            Ok(s) => s,
            Err(e) => panic!("settings after reset: {e}"),
        };
        assert_eq!(after.width_percent, 100);
        assert!(after.width_families.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn locked_takeover_restore_and_reset_protect_config_and_lock() {
        let root = std::env::temp_dir().join(format!(
            "ltk-fonts-takeover-lock-{}-{}",
            std::process::id(),
            ltk_core::random_hex_id().unwrap_or_else(|_| "0".into())
        ));
        let mut paths = AppPaths::from_root(&root);
        paths.portable = true;
        let config_path = paths.config_file();
        let store = ConfigStore::new(&config_path);
        let mut cfg = ltk_core::AppConfig::default();
        cfg.fonts.enabled = true;
        assert!(store.save(&cfg).is_ok());

        let profile = FontProfile::new(&paths, &config_path);
        let home = paths.data_dir.join("font-xdg-config");
        let conf_dir = home.join("fontconfig").join("conf.d");
        assert!(fs::create_dir_all(&conf_dir).is_ok());
        let yahei_xml = r#"<fontconfig><match target="font"><test name="family" compare="eq"><string>Microsoft YaHei</string></test><edit name="matrix" mode="assign"><matrix><double>0.90</double><double>0</double><double>0</double><double>1.00</double></matrix></edit></match></fontconfig>"#;
        let yahei = conf_dir.join("99-yahei-width.conf");
        assert!(fs::write(&yahei, yahei_xml).is_ok());
        let sha = ltk_core::sha256_hex(yahei_xml.as_bytes());

        // Unconfirmed takeover must fail without modifying disk.
        assert!(matches!(
            profile.takeover_external_width("99-yahei-width.conf", &sha, false),
            Err(FontError::Invalid(_))
        ));
        assert!(yahei.exists());

        // While font-advanced.lock is held, all three locked operations must fail with Conflict.
        let held = match SingleInstanceLock::acquire(paths.runtime_dir.join("font-advanced.lock")) {
            Ok(lock) => lock,
            Err(e) => panic!("acquire lock: {e}"),
        };
        assert!(matches!(
            profile.takeover_external_width("99-yahei-width.conf", &sha, true),
            Err(FontError::Conflict(_))
        ));
        assert!(matches!(
            profile.restore_external_width("99-yahei-width.conf"),
            Err(FontError::Conflict(_))
        ));
        assert!(matches!(
            profile.reset_advanced(),
            Err(FontError::Conflict(_))
        ));
        drop(held);

        // Once lock is released, takeover -> restore -> reset complete cleanly and sync config.
        let taken = match profile.takeover_external_width("99-yahei-width.conf", &sha, true) {
            Ok(res) => res,
            Err(e) => panic!("takeover failed: {e}"),
        };
        assert!(!yahei.exists());
        assert_eq!(taken.status.width_percent, 90);
        let saved = match profile.settings() {
            Ok(s) => s,
            Err(e) => panic!("settings after takeover: {e}"),
        };
        assert_eq!(saved.width_percent, 90);
        assert_eq!(saved.width_scope, FontsWidthScope::Families);
        assert_eq!(saved.width_families, vec!["Microsoft YaHei".to_string()]);

        let restored = match profile.restore_external_width("99-yahei-width.conf") {
            Ok(res) => res,
            Err(e) => panic!("restore failed: {e}"),
        };
        assert_eq!(restored.sha256, sha);
        assert_eq!(fs::read_to_string(&yahei).unwrap_or_default(), yahei_xml);
        let saved_after_restore = match profile.settings() {
            Ok(s) => s,
            Err(e) => panic!("settings after restore: {e}"),
        };
        assert_eq!(saved_after_restore.width_percent, 100);
        assert_eq!(saved_after_restore.width_scope, FontsWidthScope::Global);
        assert!(saved_after_restore.width_families.is_empty());

        // Apply spacing & width, then reset_advanced under lock.
        assert!(profile.apply_advanced(Some(4), Some(85), None).is_ok());
        let reset = match profile.reset_advanced() {
            Ok(s) => s,
            Err(e) => panic!("reset_advanced failed: {e}"),
        };
        assert_eq!(reset.gtk.letter_spacing_tenths_px, 0);
        assert_eq!(reset.fontconfig.width_percent, 100);
        let saved_after_reset = match profile.settings() {
            Ok(s) => s,
            Err(e) => panic!("settings after reset_advanced: {e}"),
        };
        assert_eq!(saved_after_reset.letter_spacing_tenths_px, 0);
        assert_eq!(saved_after_reset.width_percent, 100);
        assert_eq!(saved_after_reset.width_scope, FontsWidthScope::Global);
        assert!(saved_after_reset.width_families.is_empty());

        let _ = fs::remove_dir_all(&root);
    }
}
