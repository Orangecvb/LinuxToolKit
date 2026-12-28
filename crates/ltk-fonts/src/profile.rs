//! Profile-scoped font operations shared by the CLI and graphical settings.
use crate::import::RemoveResult;
use crate::{
    combined_status, refresh_fontconfig_cache, xdg_config_home, AdvancedStatus, FontError,
    FontStore, FontconfigWidthManager, GtkCssManager, GtkCssStatus, ImportResult, ImportedFont,
    Result, WidthStatus, MAX_LETTER_SPACING_TENTHS, MIN_WIDTH_PERCENT,
};
use ltk_core::{config::FontsConfig, AppPaths, ConfigStore, SingleInstanceLock};
use std::path::{Path, PathBuf};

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

    /// Reads the current managed settings and detects foreign or damaged files.
    pub fn advanced_status(&self) -> Result<AdvancedStatus> {
        combined_status(&self.config_home()?)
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
        if spacing.is_none() && width.is_none() {
            return Err(FontError::Invalid(
                "no advanced font changes requested".into(),
            ));
        }
        if spacing.is_some_and(|n| n > MAX_LETTER_SPACING_TENTHS)
            || width.is_some_and(|n| !(MIN_WIDTH_PERCENT..=100).contains(&n))
        {
            return Err(FontError::Invalid(
                "advanced font values are out of range".into(),
            ));
        }
        let _lock = SingleInstanceLock::acquire(self.paths.runtime_dir.join("font-advanced.lock"))
            .map_err(io_error)?;
        let mut config = self.config.load().map_err(io_error)?.config;
        if !config.fonts.enabled {
            return Err(FontError::Disabled);
        }
        let home = self.config_home()?;
        let gtk = GtkCssManager::new(home.clone());
        let fontconfig = FontconfigWidthManager::new(home);
        let old_gtk = spacing.map(|_| gtk.status()).transpose()?;
        let old_width = width.map(|_| fontconfig.status()).transpose()?;
        if old_gtk.as_ref().is_some_and(|s| {
            s.conflict
                || baseline
                    .is_some_and(|b| b.gtk.letter_spacing_tenths_px != s.letter_spacing_tenths_px)
        }) || old_width.as_ref().is_some_and(|s| {
            s.conflict || baseline.is_some_and(|b| b.fontconfig.width_percent != s.width_percent)
        }) {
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
            if let Some(n) = width {
                width_written = Some(fontconfig.apply(n)?);
                config.fonts.width_percent = n;
            }
            self.config.save(&config).map_err(io_error)
        })();
        if let Err(error) = result {
            let mut rollback_errors = Vec::new();
            if let (Some(written), Some(original)) = (&width_written, old_width) {
                match fontconfig.status() {
                    Ok(current) if current == *written => {
                        if let Err(err) = fontconfig.apply(original.width_percent) {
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
                        if let Err(err) = gtk.restore_letter_spacing(&original) {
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

        let cache_refreshed =
            width.is_some() && !self.paths.portable && refresh_fontconfig_cache().is_ok();
        Ok(AdvancedUpdate {
            gtk: gtk_written,
            fontconfig: width_written,
            cache_refreshed,
        })
    }
}

fn io_error(error: ltk_core::CoreError) -> FontError {
    FontError::Io(error.to_string())
}
