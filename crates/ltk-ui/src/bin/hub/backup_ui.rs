// SPDX-License-Identifier: GPL-3.0-only
//! Explicit, profile-scoped backup preview and integrity check. No restore operation.

use super::HubWindow;
use ltk_core::backup::{verify_backup_bytes, BackupRoot, MAX_BACKUP_TOTAL_BYTES};
use ltk_core::{
    create_backup, random_hex_id, read_file_bounded_nofollow, write_atomic_private_file, AppConfig,
    AppPaths, BackupManifest,
};
use slint::ComponentHandle;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

type Outcome<T> = Result<T, String>;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Preview {
    include_data: bool,
    digest: String,
}

#[derive(Default)]
struct State {
    generation: u64,
    preview: Option<Preview>,
}

impl State {
    fn invalidate(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.preview = None;
    }
}

// Keep user data/contents out of error messages, including parser error snippets.
fn snapshot(paths: &AppPaths, include_data: bool) -> Outcome<(BackupManifest, Preview)> {
    // Core uses this config solely for the archive's schema-version field.
    // Do not load/migrate a source config as a side effect of preview.
    let manifest = create_backup(paths, &AppConfig::default(), include_data, None)
        .map_err(|_| "无法读取备份来源：请检查文件权限、类型、大小及数据格式。".to_owned())?;
    let preview = Preview {
        include_data,
        digest: manifest.manifest_sha256.clone(),
    };
    Ok((manifest, preview))
}

fn summary(manifest: &BackupManifest) -> String {
    let mut total = 0usize;
    let list = manifest
        .files
        .iter()
        .map(|entry| {
            let root = match entry.root {
                BackupRoot::Config => "配置",
                BackupRoot::Data => "数据",
                BackupRoot::State => "状态",
            };
            let bytes = entry.content.len();
            total = total.saturating_add(bytes);
            format!("{root}/{}（{bytes} 字节）", entry.rel_path)
        })
        .collect::<Vec<_>>();
    let files = if list.is_empty() {
        "（没有已保存文件）".into()
    } else {
        list.join("\n")
    };
    format!(
        "{} 项，共 {} 字节（源文件正文大小）\n{}",
        manifest.files.len(),
        total,
        files
    )
}

fn safe_basename(name: &str) -> bool {
    let Some(stem) = name.strip_suffix(".json") else {
        return false;
    };
    !stem.is_empty()
        && name.len() <= 128
        && !name.starts_with('.')
        && !name.contains("..")
        && stem
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

// The profile directory is already made private by AppPaths. Reject symlink
// ancestors as well as a symlink backups directory or final file.
// Like the existing core destination writer, this relies on private
// profile-directory ownership, rather than promising isolation from a hostile same-UID process.
fn check_real_dirs(path: &Path) -> Outcome<()> {
    for ancestor in path.ancestors().filter(|p| !p.as_os_str().is_empty()) {
        match fs::symlink_metadata(ancestor) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            _ => return Err("备份目录不存在，或其路径包含符号链接/非目录。".into()),
        }
    }
    Ok(())
}

fn backup_dir(paths: &AppPaths, create: bool) -> Outcome<PathBuf> {
    check_real_dirs(&paths.data_dir)?;
    let dir = paths.data_dir.join("backups");
    if create {
        // Existing directories are never chmod'ed until checked by core.
        ltk_core::paths::ensure_private_dir(&dir)
            .map_err(|_| "无法建立私有备份目录。".to_owned())?;
    }
    check_real_dirs(&dir)?;
    Ok(dir)
}

fn read_verified(path: &Path) -> Outcome<BackupManifest> {
    let bytes = read_file_bounded_nofollow(path, MAX_BACKUP_TOTAL_BYTES)
        .map_err(|_| "不能读取备份文件：文件类型、权限或大小不符合要求。".to_owned())?
        .ok_or_else(|| "当前工具箱的备份目录中不存在此文件。".to_owned())?;
    verify_backup_bytes(&bytes)
        .map_err(|_| "备份完整性校验失败：格式、路径、大小或 SHA-256 摘要不匹配。".to_owned())
}

fn verify_named(paths: &AppPaths, name: &str) -> Outcome<BackupManifest> {
    if !safe_basename(name) {
        return Err("请输入本工具箱备份目录中的 JSON 文件名，而不是目录或路径。".into());
    }
    read_verified(&backup_dir(paths, false)?.join(name))
}

fn save_confirmed(paths: &AppPaths, confirmed: &Preview) -> Outcome<(String, BackupManifest)> {
    let (manifest, actual) = snapshot(paths, confirmed.include_data)?;
    if *confirmed != actual {
        return Err("备份来源在预览后发生变化，请重新预览并确认。未创建备份。".into());
    }
    if manifest.files.is_empty() {
        return Err("没有已保存文件，未创建空备份。".into());
    }
    // Serialize exactly the verified snapshot read after confirmation.
    // Do not re-read source files after comparing the manifest digest.
    let raw = serde_json::to_vec(&manifest).map_err(|_| "无法序列化备份。".to_owned())?;
    verify_backup_bytes(&raw)
        .map_err(|_| "待保存备份校验失败或超出大小限制。未创建备份。".to_owned())?;
    let dir = backup_dir(paths, true)?;
    let nonce = random_hex_id().map_err(|_| "无法生成唯一备份文件名。".to_owned())?;
    let name = format!("linuxtoolkit-backup-{nonce}.json");
    let dest = dir.join(&name);
    match fs::symlink_metadata(&dest) {
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        _ => return Err("备份文件名冲突或无法检查目标，请重新预览。".into()),
    }
    write_atomic_private_file(&dest, &raw)
        .map_err(|_| "保存备份失败，请检查空间和权限。".to_owned())?;
    let saved = read_verified(&dest)?;
    if saved != manifest {
        return Err("文件已写入但复读结果与预期不一致，请勿使用此文件。".into());
    }
    Ok((name, saved))
}

fn run<T: Send + 'static>(
    window: &HubWindow,
    action: impl FnOnce() -> Outcome<T> + Send + 'static,
    done: impl FnOnce(&HubWindow, Outcome<T>) + Send + 'static,
) {
    if window.get_backup_busy() {
        return;
    }
    window.set_backup_busy(true);
    let weak = window.as_weak();
    let worker = std::thread::Builder::new()
        .name("ltk-hub-backup".into())
        .spawn(move || {
            let result = action();
            let _ = weak.upgrade_in_event_loop(move |window| {
                window.set_backup_busy(false);
                done(&window, result);
            });
        });
    if worker.is_err() {
        window.set_backup_busy(false);
        window.set_backup_preview_ready(false);
        window.set_backup_note("无法启动后台备份操作。".into());
    }
}

pub(super) fn wire(window: &HubWindow, paths: AppPaths) {
    let state = Arc::new(Mutex::new(State::default()));
    window.set_backup_include_data(false);
    window.set_backup_preview_ready(false);
    window.set_backup_note(
        "默认仅归档设置原始文件。可选择受支持的有限本地数据后预览（工作流最多64项，非全盘备份）。明文归档，请妥善保管。".into(),
    );

    let weak = window.as_weak();
    let shared = Arc::clone(&state);
    window.on_backup_invalidate(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        if let Ok(mut state) = shared.lock() {
            state.invalidate();
        }
        window.set_backup_preview_ready(false);
        window.set_backup_note("备份范围已变更，请重新预览。".into());
    });

    let weak = window.as_weak();
    let source = paths.clone();
    let shared = Arc::clone(&state);
    window.on_backup_preview(move || {
        let Some(window) = weak.upgrade() else { return; };
        if window.get_backup_busy() { return; }
        let generation = {
            let Ok(mut state) = shared.lock() else { return; };
            state.invalidate();
            state.generation
        };
        window.set_backup_preview_ready(false);
        let include_data = window.get_backup_include_data();
        let source = source.clone();
        let shared = Arc::clone(&shared);
        run(&window, move || {
            let (manifest, stamp) = snapshot(&source, include_data)?;
            // Reject an over-limit serialized archive already at preview, not just when saving.
            let bytes = serde_json::to_vec(&manifest).map_err(|_| "无法预览备份。".to_owned())?;
            verify_backup_bytes(&bytes)
                .map_err(|_| "待备份文件超限或校验失败。".to_owned())?;
            Ok((summary(&manifest), stamp, !manifest.files.is_empty()))
        }, move |window, result| {
            let Ok(mut state) = shared.lock() else { return; };
            if state.generation != generation || window.get_backup_include_data() != include_data {
                return;
            }
            match result {
                Ok((note, stamp, nonempty)) => {
                    state.preview = nonempty.then_some(stamp);
                    window.set_backup_preview_ready(nonempty);
                    let scope = if include_data { "设置与有限用户数据" } else { "仅设置" };
                    window.set_backup_note(format!("预览：{scope}\n{note}\n仅归档上述原始文件；工作流最多64项，非全盘备份，不含剪贴板数据库或独立凭据库。文件正文可能含敏感信息，请妥善保管明文归档。头部schema为当前应用版本，不代表已校验源配置语法、版本或可恢复性。确认后才写入。").into());
                }
                Err(reason) => window.set_backup_note(reason.into()),
            }
        });
    });

    let weak = window.as_weak();
    let source = paths.clone();
    let shared = Arc::clone(&state);
    window.on_create_backup(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        if window.get_backup_busy() || !window.get_backup_preview_ready() {
            return;
        }
        let stamp = {
            let Ok(mut state) = shared.lock() else {
                return;
            };
            let stamp = state.preview.take();
            state.invalidate();
            stamp
        };
        window.set_backup_preview_ready(false);
        let Some(stamp) = stamp.filter(|s| s.include_data == window.get_backup_include_data())
        else {
            window.set_backup_note("请先预览并核对备份范围。".into());
            return;
        };
        let source = source.clone();
        run(
            &window,
            move || {
                save_confirmed(&source, &stamp).map(|(name, manifest)| (name, summary(&manifest)))
            },
            |window, result| match result {
                Ok((name, note)) => {
                    window.set_backup_verify_name(name.as_str().into());
                    window.set_backup_note(
                        format!(
                            "已保存并复读验证：{name}\n{}\n已核对原始文件内容的 SHA-256 完整性（非签名认证）。头部schema为当前应用版本，不证明源配置语法、版本或可恢复性；本页不提供恢复。随机文件名与原子写不防同UID恶意替换。",
                            note
                        )
                        .into(),
                    );
                }
                Err(reason) => window.set_backup_note(reason.into()),
            },
        );
    });

    let weak = window.as_weak();
    window.on_backup_verify(move || {
        let Some(window) = weak.upgrade() else {
            return;
        };
        if window.get_backup_busy() {
            return;
        }
        // Verification replaces the displayed preview, so it revokes the prior confirmation.
        if let Ok(mut state) = state.lock() {
            state.invalidate();
        }
        window.set_backup_preview_ready(false);
        let name = window.get_backup_verify_name().to_string();
        let paths = paths.clone();
        run(
            &window,
            move || verify_named(&paths, &name).map(|manifest| summary(&manifest)),
            |window, result| match result {
                Ok(note) => window.set_backup_note(
                    format!(
                        "归档原始文件的 SHA-256 完整性校验通过。非签名认证；头部schema为创建时应用版本，不证明源文件语法、版本或可恢复性，本页不提供恢复。\n{}",
                        note
                    )
                    .into(),
                ),
                Err(reason) => window.set_backup_note(reason.into()),
            },
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn basename_is_profile_local() {
        for allowed in ["linuxtoolkit-backup-123.json", "test_0.json"] {
            assert!(safe_basename(allowed));
        }
        for denied in [
            "",
            ".json",
            "../a.json",
            "/a.json",
            "a/b.json",
            "a\\b.json",
            ".hidden.json",
            "a..b.json",
            "x.toml",
            "x\n.json",
        ] {
            assert!(!safe_basename(denied));
        }
    }

    #[test]
    fn scope_changes_invalidate_confirmation() {
        let mut state = State {
            generation: 3,
            preview: Some(Preview {
                include_data: true,
                digest: "test".into(),
            }),
        };
        state.invalidate();
        assert_eq!(state.generation, 4);
        assert!(state.preview.is_none());
    }

    #[test]
    fn source_change_scope_and_integrity_guards() -> Result<(), Box<dyn std::error::Error>> {
        let root = std::env::temp_dir().join(format!("ltk-ui-backup-test-{}", random_hex_id()?));
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        let paths = AppPaths::from_root(root);
        paths.ensure_dirs()?;
        fs::write(paths.config_file(), "schema_version = 3\n[general]\n")?;
        fs::create_dir_all(paths.data_dir.join("automation"))?;
        fs::write(paths.data_dir.join("automation/todos.json"), "[]")?;
        let (settings, stamp) = snapshot(&paths, false)?;
        let (full, _) = snapshot(&paths, true)?;
        assert_eq!(settings.files.len(), 1);
        assert_eq!(full.files.len(), 2);
        fs::write(paths.config_file(), "schema_version = 3\n# changed\n")?;
        assert!(save_confirmed(&paths, &stamp).is_err());
        assert!(!paths.data_dir.join("backups").exists());
        let (_, stamp) = snapshot(&paths, false)?;
        let (name, saved) = save_confirmed(&paths, &stamp)?;
        assert_eq!(verify_named(&paths, &name)?, saved);
        let dir = paths.data_dir.join("backups");
        symlink(dir.join(&name), dir.join("link.json"))?;
        assert!(verify_named(&paths, "link.json").is_err());
        let mut tampered = saved;
        tampered.files[0].content.push('x');
        fs::write(dir.join(&name), serde_json::to_vec(&tampered)?)?;
        assert!(verify_named(&paths, &name).is_err());
        Ok(())
    }
}
