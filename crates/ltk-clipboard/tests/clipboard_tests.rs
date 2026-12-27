//! Comprehensive unit and integration tests for `ltk-clipboard` (P2-T01 & P2-T02).

use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine as _;
use ltk_clipboard::{
    BackendKind, ClipboardBackendProbe, ClipboardError, ClipboardHistory, ClipboardKind,
    ClipboardPayload, ClipboardPolicy, ClipboardRpcRequest, ClipboardRpcResponse, ClipboardService,
    ExpansionContext, ExpansionOutcome, HistoryQuery, SelectedClipboardBackend, SkipReason,
    Snippet, TriggerKind,
};
use ltk_platform::{ClipboardBackend, SessionKind};
use std::collections::BTreeMap;
use std::error::Error;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

type TestResult = Result<(), Box<dyn Error>>;

fn temp_dir(tag: &str) -> PathBuf {
    let nonce = ltk_core::random_hex_id().unwrap_or_else(|_| "0".to_string());
    let dir = std::env::temp_dir().join(format!("ltk-clip-test-{tag}-{nonce}"));
    let _ = std::fs::remove_dir_all(&dir);
    assert!(std::fs::create_dir_all(&dir).is_ok());
    dir
}

fn manual_backend() -> SelectedClipboardBackend {
    SelectedClipboardBackend::from_probe(ClipboardBackendProbe {
        backend_kind: BackendKind::PortalSessionRequired,
        backend_name: "xdg-portal-clipboard-session".to_string(),
        session_kind: SessionKind::Wayland,
        desktop: Some("ubuntu:GNOME".to_string()),
        has_wlr_data_control: false,
        has_ext_data_control: false,
        has_wl_clipboard_tools: false,
        has_xclip: false,
        has_xsel: false,
        has_portal_clipboard: true,
        can_monitor: false,
        can_direct_io: false,
        warning: Some("Passive monitoring unavailable on GNOME Wayland".to_string()),
    })
}

#[test]
fn history_types_dedup_favorites_recycle_bin_search_and_limits() -> TestResult {
    let mut hist = ClipboardHistory::new();
    let policy = ClipboardPolicy {
        max_items: 3,
        max_item_bytes: 1024,
        max_total_bytes: 4096,
        retention_secs: 100,
        recycle_retention_secs: 50,
        ..ClipboardPolicy::default()
    };

    // Text (Chinese + ASCII), Image, FileRefs
    let r1 = hist.record(
        ClipboardPayload::Text {
            text: "你好 LinuxToolKit".to_string(),
            mime: "text/plain;charset=utf-8".to_string(),
        },
        Some("org.gnome.Terminal".to_string()),
        false,
        &policy,
        100,
    )?;
    assert!(!r1.deduplicated);

    // Dedup promotes item and increments use_count
    let r1_dup = hist.record(
        ClipboardPayload::Text {
            text: "你好 LinuxToolKit".to_string(),
            mime: "text/plain;charset=utf-8".to_string(),
        },
        Some("org.gnome.TextEditor".to_string()),
        false,
        &policy,
        105,
    )?;
    assert!(r1_dup.deduplicated);
    assert_eq!(r1_dup.item_id, r1.item_id);
    assert_eq!(hist.get(r1.item_id).map(|i| i.use_count), Some(2));

    // Favorite item 1 so capacity eviction must protect it
    hist.set_favorite(r1.item_id, true)?;

    // Image item
    let png_bytes = b"\x89PNG\r\n\x1a\nfake-png";
    let r2 = hist.record(
        ClipboardPayload::Image {
            mime: "image/png".to_string(),
            width: Some(10),
            height: Some(10),
            data_b64: BASE64.encode(png_bytes),
            byte_len: png_bytes.len(),
        },
        Some("screenshot".to_string()),
        false,
        &policy,
        110,
    )?;

    // FileRefs item
    let r3 = hist.record(
        ClipboardPayload::FileRefs {
            paths: vec!["/home/orange/文档.txt".to_string()],
            uris: vec!["file:///home/orange/%E6%96%87%E6%A1%A3.txt".to_string()],
        },
        Some("nautilus".to_string()),
        false,
        &policy,
        120,
    )?;

    // Fourth item triggers eviction of oldest non-favorite (r2 image), protecting r1 favorite!
    let r4 = hist.record(
        ClipboardPayload::Text {
            text: "fourth item".to_string(),
            mime: "text/plain;charset=utf-8".to_string(),
        },
        None,
        false,
        &policy,
        130,
    )?;
    assert_eq!(r4.evicted_count, 1);
    assert!(hist.get(r1.item_id).is_some(), "favorite must be protected");
    assert!(
        hist.get(r2.item_id).is_none(),
        "oldest non-favorite evicted"
    );
    assert!(hist.get(r3.item_id).is_some());

    // Search & kind filter
    let file_res = hist.search(&HistoryQuery {
        kind: Some(ClipboardKind::FileRefs),
        ..HistoryQuery::default()
    });
    assert_eq!(file_res.total_matched, 1);
    assert_eq!(file_res.items[0].id, r3.item_id);

    // Pagination
    let page = hist.search(&HistoryQuery {
        offset: 0,
        limit: 2,
        ..HistoryQuery::default()
    });
    assert_eq!(page.total_matched, 3);
    assert_eq!(page.items.len(), 2);
    assert!(page.truncated);

    // Oversized item rejected
    let too_big = hist.record(
        ClipboardPayload::Text {
            text: "x".repeat(2048),
            mime: "text/plain".to_string(),
        },
        None,
        false,
        &policy,
        135,
    );
    assert!(too_big.is_err());

    // Recycle bin soft delete & restore & retention expiry
    hist.soft_delete(r3.item_id, 140)?;
    let bin = hist.search(&HistoryQuery {
        recycle_bin: true,
        ..HistoryQuery::default()
    });
    assert_eq!(bin.total_matched, 1);
    hist.restore(r3.item_id, 145)?;
    assert!(hist.get(r3.item_id).is_some_and(|i| i.deleted_at.is_none()));

    // Retention expiry drops non-favorite active items past 100s, keeps favorite!
    hist.soft_delete(r3.item_id, 150)?;
    let expired = hist.enforce_limits(&policy, 500);
    assert_eq!(expired, 2); // r3 (bin expired) + r4 (active expired)
    assert!(hist.get(r1.item_id).is_some(), "favorite survives expiry");
    Ok(())
}

#[test]
fn encrypted_persistence_lock_conflict_quarantine_and_export() -> TestResult {
    let dir = temp_dir("persist");
    let secret_marker = "PLAINTEXT_CANARY_HISTORY_ITEM_9988";

    {
        let svc = ClipboardService::open_with_backend(
            &dir,
            ClipboardPolicy::default(),
            manual_backend(),
        )?;

        // Second writer lock on same dir MUST fail
        let dup =
            ClipboardService::open_with_backend(&dir, ClipboardPolicy::default(), manual_backend());
        assert!(dup.is_err(), "concurrent writer must be rejected by flock");

        // Record normal text + file refs
        let rec = svc.handle_request(ClipboardRpcRequest::RecordText {
            text: secret_marker.to_string(),
            mime: None,
            source_app: Some("org.gnome.TextEditor".to_string()),
            mime_hint: None,
        });
        assert!(matches!(rec, ClipboardRpcResponse::Recorded(_)));

        let rec_files = svc.handle_request(ClipboardRpcRequest::RecordFileRefs {
            uri_list: Some("file:///tmp/my%20note.md\n".to_string()),
            paths: vec![],
            source_app: Some("nautilus".to_string()),
        });
        assert!(matches!(rec_files, ClipboardRpcResponse::Recorded(_)));

        // Verify store on disk is 0o600 and does NOT contain plaintext canary!
        let enc_path = dir.join("clipboard-store.enc.json");
        let meta = std::fs::metadata(&enc_path)?;
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        let key_meta = std::fs::metadata(dir.join("clipboard.key"))?;
        assert_eq!(key_meta.permissions().mode() & 0o777, 0o600);
        let raw_on_disk = std::fs::read_to_string(&enc_path)?;
        assert!(
            !raw_on_disk.contains(secret_marker),
            "encrypted store must not leak plaintext"
        );
        assert!(raw_on_disk.contains("chacha20poly1305"));

        // Export creates 0o600 private file
        let export_path = dir.join("export.json");
        let exp = svc.handle_request(ClipboardRpcRequest::Export {
            output_path: export_path.clone(),
            include_sensitive: false,
            include_deleted: false,
        });
        assert!(matches!(exp, ClipboardRpcResponse::Count { count: 2, .. }));
        assert_eq!(
            std::fs::metadata(&export_path)?.permissions().mode() & 0o777,
            0o600
        );
    }

    // Reopen service and verify restart persistence decrypted accurately
    {
        let svc = ClipboardService::open_with_backend(
            &dir,
            ClipboardPolicy::default(),
            manual_backend(),
        )?;
        let res = svc.handle_request(ClipboardRpcRequest::Search {
            query: HistoryQuery {
                query: "CANARY".to_string(),
                ..HistoryQuery::default()
            },
        });
        match res {
            ClipboardRpcResponse::History(h) => {
                assert_eq!(h.total_matched, 1);
                assert!(h.items[0].preview.contains(secret_marker));
            }
            other => return Err(format!("unexpected search reply: {other:?}").into()),
        }

        // Clear + rotate key succeeds and keeps empty store readable after restart
        let cleared = svc.handle_request(ClipboardRpcRequest::ClearAll {
            include_favorites: true,
            rotate_key: true,
        });
        assert!(matches!(
            cleared,
            ClipboardRpcResponse::Count { count: 2, .. }
        ));
    }

    // Corrupt store file is quarantined rather than deleted silently
    let enc_path = dir.join("clipboard-store.enc.json");
    std::fs::write(&enc_path, "{corrupt json")?;
    {
        let svc = ClipboardService::open_with_backend(
            &dir,
            ClipboardPolicy::default(),
            manual_backend(),
        )?;
        let h = svc.health_snapshot();
        assert!(
            h.last_error
                .as_deref()
                .is_some_and(|s| s.contains("quarantined")),
            "health must report quarantined corrupt store: {h:?}"
        );
        let quarantined = std::fs::read_dir(&dir)?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
            .count();
        assert_eq!(quarantined, 1);
    }

    // Symlink store file MUST be rejected
    let sym_dir = temp_dir("symlink");
    let target = sym_dir.join("target.json");
    std::fs::write(&target, "{}")?;
    std::os::unix::fs::symlink(&target, sym_dir.join("clipboard-store.enc.json"))?;
    let sym_res =
        ClipboardService::open_with_backend(&sym_dir, ClipboardPolicy::default(), manual_backend());
    assert!(sym_res.is_err(), "symlink store must be rejected");

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&sym_dir);
    Ok(())
}

#[test]
fn privacy_guards_pause_app_revocation_and_backend_honesty() -> TestResult {
    let dir = temp_dir("privacy");
    let backend = manual_backend();
    assert!(!backend.can_monitor());
    assert!(backend.read_text().is_err());
    assert!(backend.write_text("hi").is_err());

    let svc = ClipboardService::open_with_backend(&dir, ClipboardPolicy::default(), backend)?;

    // Excluded password manager app blocked
    let r1 = svc.handle_request(ClipboardRpcRequest::RecordText {
        text: "totally normal text".to_string(),
        mime: None,
        source_app: Some("org.keepassxc.KeePassXC".to_string()),
        mime_hint: None,
    });
    assert!(matches!(
        r1,
        ClipboardRpcResponse::Skipped {
            reason: SkipReason::ExcludedApp { .. }
        }
    ));

    // Password MIME hint blocked
    let r2 = svc.handle_request(ClipboardRpcRequest::RecordText {
        text: "plain".to_string(),
        mime: None,
        source_app: Some("firefox".to_string()),
        mime_hint: Some("x-kde-passwordManagerHint".to_string()),
    });
    assert!(matches!(
        r2,
        ClipboardRpcResponse::Skipped {
            reason: SkipReason::PasswordHint { .. }
        }
    ));

    // High-confidence credential pattern blocked by default
    let r3 = svc.handle_request(ClipboardRpcRequest::RecordText {
        text: "OPENAI_API_KEY=sk-1234567890abcdefghijklmnop".to_string(),
        mime: None,
        source_app: Some("terminal".to_string()),
        mime_hint: None,
    });
    assert!(matches!(
        r3,
        ClipboardRpcResponse::Skipped {
            reason: SkipReason::SensitiveContent
        }
    ));

    // Pause blocks recording; resume re-enables
    svc.handle_request(ClipboardRpcRequest::Pause);
    let r4 = svc.handle_request(ClipboardRpcRequest::RecordText {
        text: "while paused".to_string(),
        mime: None,
        source_app: Some("editor".to_string()),
        mime_hint: None,
    });
    assert!(matches!(
        r4,
        ClipboardRpcResponse::Skipped {
            reason: SkipReason::Paused
        }
    ));
    svc.handle_request(ClipboardRpcRequest::Resume);

    // Record from custom app then revoke its permission -> purged retroactively & blocked going forward!
    let r5 = svc.handle_request(ClipboardRpcRequest::RecordText {
        text: "from secret custom app".to_string(),
        mime: None,
        source_app: Some("com.example.CustomVault".to_string()),
        mime_hint: None,
    });
    assert!(matches!(r5, ClipboardRpcResponse::Recorded(_)));

    let revoked = svc.handle_request(ClipboardRpcRequest::RevokeApp {
        app_id: "com.example.CustomVault".to_string(),
    });
    assert!(matches!(
        revoked,
        ClipboardRpcResponse::Count { count: 1, .. }
    ));

    let r6 = svc.handle_request(ClipboardRpcRequest::RecordText {
        text: "future copy".to_string(),
        mime: None,
        source_app: Some("com.example.CustomVault".to_string()),
        mime_hint: None,
    });
    assert!(matches!(
        r6,
        ClipboardRpcResponse::Skipped {
            reason: SkipReason::ExcludedApp { .. }
        }
    ));

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn snippets_cjk_ime_password_regex_variables_confirmation_and_misfire() -> TestResult {
    let dir = temp_dir("snippets");
    let svc =
        ClipboardService::open_with_backend(&dir, ClipboardPolicy::default(), manual_backend())?;

    // Seed safe clipboard text
    svc.handle_request(ClipboardRpcRequest::RecordText {
        text: "SAFE_CLIP".to_string(),
        mime: None,
        source_app: Some("editor".to_string()),
        mime_hint: None,
    });

    // Add literal ASCII prefix snippet with confirmation gate & env allowlist check
    svc.handle_request(ClipboardRpcRequest::UpsertSnippet {
        snippet: Snippet {
            id: "sig".to_string(),
            name: "Signature".to_string(),
            trigger: TriggerKind::Prefix {
                text: ";sig".to_string(),
            },
            template: "Regards, {{var:name}} | clip={{clipboard}} | secret={{env:MY_SUPER_SECRET}} {{cursor}}".to_string(),
            enabled: true,
            require_confirmation: true,
            word_boundary: true,
            allowed_apps: vec![],
            excluded_apps: vec![],
            tags: vec![],
        },
    });

    // Add CJK trigger snippet
    svc.handle_request(ClipboardRpcRequest::UpsertSnippet {
        snippet: Snippet {
            id: "cn_date".to_string(),
            name: "中文日期".to_string(),
            trigger: TriggerKind::Prefix {
                text: "；日期".to_string(),
            },
            template: "日期：{{date}}".to_string(),
            enabled: true,
            require_confirmation: false,
            word_boundary: true,
            allowed_apps: vec![],
            excluded_apps: vec![],
            tags: vec![],
        },
    });

    // Add regex snippet with capture interpolation
    svc.handle_request(ClipboardRpcRequest::UpsertSnippet {
        snippet: Snippet {
            id: "issue".to_string(),
            name: "Issue link".to_string(),
            trigger: TriggerKind::Regex {
                pattern: r"#(\d+)".to_string(),
            },
            template: "https://example.invalid/issues/$1".to_string(),
            enabled: true,
            require_confirmation: false,
            word_boundary: false,
            allowed_apps: vec![],
            excluded_apps: vec![],
            tags: vec![],
        },
    });

    // Invalid regex rejected cleanly
    let bad_re = svc.handle_request(ClipboardRpcRequest::UpsertSnippet {
        snippet: Snippet {
            id: "bad".to_string(),
            name: "Bad".to_string(),
            trigger: TriggerKind::Regex {
                pattern: "[unclosed".to_string(),
            },
            template: "x".to_string(),
            enabled: true,
            require_confirmation: false,
            word_boundary: false,
            allowed_apps: vec![],
            excluded_apps: vec![],
            tags: vec![],
        },
    });
    assert!(matches!(bad_re, ClipboardRpcResponse::Error { code, .. } if code == "invalid_regex"));

    // 1. IME composition active -> blocked (prevents corrupting CJK preedit!)
    let ime = svc.handle_request(ClipboardRpcRequest::Expand {
        input: "你好；日期".to_string(),
        context: ExpansionContext {
            ime_composing: true,
            ..ExpansionContext::default()
        },
    });
    assert!(matches!(
        ime,
        ClipboardRpcResponse::Expansion(ExpansionOutcome::Blocked {
            reason: SkipReason::ImeComposing
        })
    ));

    // 2. Password field -> blocked
    let pwd = svc.handle_request(ClipboardRpcRequest::Expand {
        input: ";sig".to_string(),
        context: ExpansionContext {
            is_password_field: true,
            ..ExpansionContext::default()
        },
    });
    assert!(matches!(
        pwd,
        ClipboardRpcResponse::Expansion(ExpansionOutcome::Blocked {
            reason: SkipReason::PasswordField
        })
    ));

    // 3. Anti-misfire: ASCII word immediately preceding `;sig` does NOT trigger
    let misfire = svc.handle_request(ClipboardRpcRequest::Expand {
        input: "foo;sig".to_string(),
        context: ExpansionContext::default(),
    });
    assert!(matches!(
        misfire,
        ClipboardRpcResponse::Expansion(ExpansionOutcome::NoMatch)
    ));

    // 4. Optional confirmation gate
    let mut vars = BTreeMap::new();
    vars.insert("name".to_string(), "Orange".to_string());
    let need_confirm = svc.handle_request(ClipboardRpcRequest::Expand {
        input: "hello ;sig".to_string(),
        context: ExpansionContext {
            confirmed: false,
            custom_vars: vars.clone(),
            ..ExpansionContext::default()
        },
    });
    assert!(matches!(
        need_confirm,
        ClipboardRpcResponse::Expansion(ExpansionOutcome::NeedsConfirmation { snippet_id, .. })
            if snippet_id == "sig"
    ));

    // Confirmed expansion substitutes vars + safe clipboard, blocks non-allowlisted env var, sets cursor offset
    let expanded = svc.handle_request(ClipboardRpcRequest::Expand {
        input: "hello ;sig".to_string(),
        context: ExpansionContext {
            confirmed: true,
            custom_vars: vars,
            ..ExpansionContext::default()
        },
    });
    match expanded {
        ClipboardRpcResponse::Expansion(ExpansionOutcome::Expanded {
            output,
            cursor_offset,
            ..
        }) => {
            assert!(output.starts_with("hello Regards, Orange | clip=SAFE_CLIP | secret="));
            assert!(!output.contains("{{cursor}}"));
            assert!(cursor_offset.is_some());
        }
        other => return Err(format!("expected Expanded, got {other:?}").into()),
    }

    // 5. CJK expansion after non-ASCII chars slices cleanly on UTF-8 boundary
    let cn = svc.handle_request(ClipboardRpcRequest::Expand {
        input: "你好；日期".to_string(),
        context: ExpansionContext::default(),
    });
    match cn {
        ClipboardRpcResponse::Expansion(ExpansionOutcome::Expanded { output, .. }) => {
            assert!(
                output.starts_with("你好日期：20"),
                "unexpected output: {output}"
            );
        }
        other => return Err(format!("expected CJK expansion, got {other:?}").into()),
    }

    // 6. Regex trigger capture interpolation
    let re_out = svc.handle_request(ClipboardRpcRequest::Expand {
        input: "fixed #42".to_string(),
        context: ExpansionContext::default(),
    });
    match re_out {
        ClipboardRpcResponse::Expansion(ExpansionOutcome::Expanded { output, .. }) => {
            assert_eq!(output, "fixed https://example.invalid/issues/42");
        }
        other => return Err(format!("expected regex expansion, got {other:?}").into()),
    }

    let _ = std::fs::remove_dir_all(&dir);
    Ok(())
}

#[test]
fn audit_regressions_export_perms_copyback_guards_amplification_and_plaintext_quarantine(
) -> TestResult {
    // 1. Export must NOT chmod 0700 a pre-existing caller-supplied parent directory.
    let dir = temp_dir("audit");
    let export_dir = temp_dir("export-parent");
    std::fs::set_permissions(&export_dir, std::fs::Permissions::from_mode(0o755))?;
    let export_file = export_dir.join("out.json");

    {
        let policy = ClipboardPolicy {
            store_sensitive: true,
            ..ClipboardPolicy::default()
        };
        let svc = ClipboardService::open_with_backend(&dir, policy, manual_backend())?;
        svc.handle_request(ClipboardRpcRequest::RecordText {
            text: "normal active".to_string(),
            mime: None,
            source_app: None,
            mime_hint: None,
        });
        svc.handle_request(ClipboardRpcRequest::RecordText {
            text: "password=super_secret_audit_val".to_string(),
            mime: None,
            source_app: None,
            mime_hint: None,
        });

        let exp = svc.handle_request(ClipboardRpcRequest::Export {
            output_path: export_file.clone(),
            include_sensitive: false,
            include_deleted: false,
        });
        assert!(matches!(exp, ClipboardRpcResponse::Count { count: 1, .. }));
        assert_eq!(
            std::fs::metadata(&export_dir)?.permissions().mode() & 0o777,
            0o755,
            "Export must not mutate pre-existing parent directory permissions"
        );
        assert_eq!(
            std::fs::metadata(&export_file)?.permissions().mode() & 0o777,
            0o600,
            "Exported file must be created with 0o600"
        );

        // 2. CopyBack rejects deleted items AND rejects sensitive items unless opted in.
        svc.handle_request(ClipboardRpcRequest::Delete { id: 1 });
        let cb_del = svc.handle_request(ClipboardRpcRequest::CopyBack {
            id: 1,
            allow_sensitive: false,
        });
        assert!(matches!(
            cb_del,
            ClipboardRpcResponse::Error { code, .. } if code == "not_found"
        ));
        let cb_sens = svc.handle_request(ClipboardRpcRequest::CopyBack {
            id: 2,
            allow_sensitive: false,
        });
        assert!(matches!(
            cb_sens,
            ClipboardRpcResponse::Error { code, .. } if code == "privacy_blocked"
        ));

        // 3. GetItem on sensitive item wipes digest too.
        let gi = svc.handle_request(ClipboardRpcRequest::GetItem {
            id: 2,
            include_sensitive: false,
        });
        match gi {
            ClipboardRpcResponse::Item(it) => {
                assert!(
                    it.digest.is_empty(),
                    "redacted sensitive item must wipe digest"
                );
                assert_eq!(it.preview, "[SENSITIVE REDACTED]");
            }
            other => return Err(format!("expected redacted Item, got {other:?}").into()),
        }

        // 4. Template expansion amplification is bounded by MAX_EXPANDED_BYTES.
        svc.handle_request(ClipboardRpcRequest::RecordText {
            text: "A".repeat(1024),
            mime: None,
            source_app: None,
            mime_hint: None,
        });
        svc.handle_request(ClipboardRpcRequest::UpsertSnippet {
            snippet: Snippet {
                id: "bomb".to_string(),
                name: "Bomb".to_string(),
                trigger: TriggerKind::Prefix {
                    text: ";bomb".to_string(),
                },
                template: "{{clipboard}}".repeat(400),
                enabled: true,
                require_confirmation: false,
                word_boundary: true,
                allowed_apps: vec![],
                excluded_apps: vec![],
                tags: vec![],
            },
        });
        let amp = svc.handle_request(ClipboardRpcRequest::Expand {
            input: ";bomb".to_string(),
            context: ExpansionContext::default(),
        });
        assert!(matches!(
            amp,
            ClipboardRpcResponse::Expansion(ExpansionOutcome::Blocked {
                reason: SkipReason::OutputLimitExceeded { .. }
            })
        ));
    }

    // 5. Corrupt plaintext store is quarantined instead of silently overwritten.
    let plain_dir = temp_dir("plain-corrupt");
    std::fs::write(plain_dir.join("clipboard-store.json"), "{broken json")?;
    {
        let policy = ClipboardPolicy {
            encrypted_at_rest: false,
            ..ClipboardPolicy::default()
        };
        let svc = ClipboardService::open_with_backend(&plain_dir, policy, manual_backend())?;
        let h = svc.health_snapshot();
        assert!(h.last_error.is_some());
        let quarantined = std::fs::read_dir(&plain_dir)?
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".corrupt-"))
            .count();
        assert_eq!(quarantined, 1);
    }

    // 6. Empty app_id rejected for ExcludeApp and RevokeApp.
    {
        let svc = ClipboardService::open_with_backend(
            &dir,
            ClipboardPolicy::default(),
            manual_backend(),
        )?;
        assert!(matches!(
            svc.handle_request(ClipboardRpcRequest::ExcludeApp {
                app_id: "   ".to_string()
            }),
            ClipboardRpcResponse::Error { code, .. } if code == "invalid_input"
        ));
        assert!(matches!(
            svc.handle_request(ClipboardRpcRequest::RevokeApp {
                app_id: "".to_string()
            }),
            ClipboardRpcResponse::Error { code, .. } if code == "invalid_input"
        ));
    }

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&export_dir);
    let _ = std::fs::remove_dir_all(&plain_dir);
    Ok(())
}

#[test]
fn c002_labels_edit_regex_preview_import_export_and_favorites_persistence() -> TestResult {
    let dir = temp_dir("c002-history");
    let export_dir = temp_dir("c002-export");
    let policy = ClipboardPolicy {
        preview_max_chars: 18,
        max_items: 8,
        max_total_bytes: 1024 * 1024,
        cleanup_interval_secs: 0,
        ..ClipboardPolicy::default()
    };
    let id;
    {
        let svc = ClipboardService::open_with_backend(&dir, policy.clone(), manual_backend())?;
        let rec = svc.handle_request(ClipboardRpcRequest::RecordText {
            text: "abcdefghijklmnopqrstuvwxyz 12345".to_string(),
            mime: None,
            source_app: Some("org.gnome.Terminal".to_string()),
            mime_hint: None,
        });
        let ClipboardRpcResponse::Recorded(outcome) = rec else {
            return Err(format!("expected record: {rec:?}").into());
        };
        id = outcome.item_id;
        let list = svc.handle_request(ClipboardRpcRequest::Search {
            query: HistoryQuery {
                limit: 10,
                ..HistoryQuery::default()
            },
        });
        let ClipboardRpcResponse::History(history) = list else {
            return Err(format!("expected history: {list:?}").into());
        };
        assert!(history.items[0].preview.chars().count() <= 19);
        assert!(history.items[0].preview.ends_with('…'));

        let label = svc.handle_request(ClipboardRpcRequest::SetLabel {
            id,
            label: Some("Work".to_string()),
        });
        assert!(matches!(label, ClipboardRpcResponse::Ok { .. }));
        let by_label = svc.handle_request(ClipboardRpcRequest::Search {
            query: HistoryQuery {
                query: "work".to_string(),
                ..HistoryQuery::default()
            },
        });
        assert!(matches!(by_label, ClipboardRpcResponse::History(h) if h.total_matched == 1));

        let edited = svc.handle_request(ClipboardRpcRequest::UpdateText {
            id,
            text: "edited alpha 987".to_string(),
        });
        assert!(matches!(edited, ClipboardRpcResponse::Ok { .. }));
        let regex = svc.handle_request(ClipboardRpcRequest::Search {
            query: HistoryQuery {
                query: "alpha\\s+\\d{3}".to_string(),
                regex: true,
                ..HistoryQuery::default()
            },
        });
        assert!(matches!(regex, ClipboardRpcResponse::History(h) if h.total_matched == 1));
        let bad_regex = svc.handle_request(ClipboardRpcRequest::Search {
            query: HistoryQuery {
                query: "[unclosed".to_string(),
                regex: true,
                ..HistoryQuery::default()
            },
        });
        assert!(
            matches!(bad_regex, ClipboardRpcResponse::Error { code, .. } if code == "invalid_regex")
        );

        let image_bytes = b"fake-image-bytes";
        let image = svc.handle_request(ClipboardRpcRequest::RecordImage {
            mime: "image/png".to_string(),
            data_b64: BASE64.encode(image_bytes),
            width: Some(2),
            height: Some(2),
            source_app: Some("screenshot".to_string()),
        });
        assert!(matches!(image, ClipboardRpcResponse::Recorded(_)));

        let export_path = export_dir.join("backup.json");
        let exported = svc.handle_request(ClipboardRpcRequest::Export {
            output_path: export_path.clone(),
            include_sensitive: false,
            include_deleted: false,
        });
        assert!(matches!(
            exported,
            ClipboardRpcResponse::Count { count: 2, .. }
        ));
    }

    let import_dir = temp_dir("c002-import");
    {
        let svc =
            ClipboardService::open_with_backend(&import_dir, policy.clone(), manual_backend())?;
        let exported = svc.handle_request(ClipboardRpcRequest::Import {
            input_path: export_dir.join("backup.json"),
            include_sensitive: false,
        });
        assert!(matches!(
            exported,
            ClipboardRpcResponse::Count { count: 2, .. }
        ));
        let images = svc.handle_request(ClipboardRpcRequest::Search {
            query: HistoryQuery {
                kind: Some(ClipboardKind::Image),
                ..HistoryQuery::default()
            },
        });
        assert!(matches!(images, ClipboardRpcResponse::History(h) if h.total_matched == 1));

        let bad_path = export_dir.join("bad.json");
        std::fs::write(&bad_path, "{not-json")?;
        let bad = svc.handle_request(ClipboardRpcRequest::Import {
            input_path: bad_path,
            include_sensitive: false,
        });
        assert!(matches!(bad, ClipboardRpcResponse::Error { code, .. } if code == "invalid_input"));

        #[cfg(unix)]
        {
            let link = export_dir.join("backup-link.json");
            std::os::unix::fs::symlink(export_dir.join("backup.json"), &link)?;
            let linked = svc.handle_request(ClipboardRpcRequest::Import {
                input_path: link,
                include_sensitive: false,
            });
            assert!(
                matches!(linked, ClipboardRpcResponse::Error { code, .. } if code == "invalid_input")
            );
        }
    }

    let fav_dir = temp_dir("c002-fav-only");
    let fav_policy = ClipboardPolicy {
        persist_favorites_only: true,
        cleanup_interval_secs: 0,
        ..ClipboardPolicy::default()
    };
    {
        let svc =
            ClipboardService::open_with_backend(&fav_dir, fav_policy.clone(), manual_backend())?;
        let first = svc.handle_request(ClipboardRpcRequest::RecordText {
            text: "favorite survives".to_string(),
            mime: None,
            source_app: None,
            mime_hint: None,
        });
        let ClipboardRpcResponse::Recorded(outcome) = first else {
            return Err(format!("expected favorite record: {first:?}").into());
        };
        let fav = svc.handle_request(ClipboardRpcRequest::SetFavorite {
            id: outcome.item_id,
            favorite: true,
        });
        assert!(matches!(fav, ClipboardRpcResponse::Ok { .. }));
        let second = svc.handle_request(ClipboardRpcRequest::RecordText {
            text: "ephemeral non favorite".to_string(),
            mime: None,
            source_app: None,
            mime_hint: None,
        });
        assert!(matches!(second, ClipboardRpcResponse::Recorded(_)));
    }
    {
        let svc = ClipboardService::open_with_backend(&fav_dir, fav_policy, manual_backend())?;
        let list = svc.handle_request(ClipboardRpcRequest::Search {
            query: HistoryQuery::default(),
        });
        let ClipboardRpcResponse::History(history) = list else {
            return Err(format!("expected history: {list:?}").into());
        };
        assert_eq!(history.total_matched, 1);
        assert!(history.items[0].preview.contains("favorite survives"));
    }

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&export_dir);
    let _ = std::fs::remove_dir_all(&import_dir);
    let _ = std::fs::remove_dir_all(&fav_dir);
    Ok(())
}

#[test]
fn c002_private_mode_cleanup_and_startup_cleanup() -> TestResult {
    let dir = temp_dir("c002-private");
    let policy = ClipboardPolicy {
        cleanup_interval_secs: 0,
        ..ClipboardPolicy::default()
    };
    let id;
    {
        let svc = ClipboardService::open_with_backend(&dir, policy.clone(), manual_backend())?;
        let rec = svc.handle_request(ClipboardRpcRequest::RecordText {
            text: "private mode test".to_string(),
            mime: None,
            source_app: None,
            mime_hint: None,
        });
        let ClipboardRpcResponse::Recorded(outcome) = rec else {
            return Err(format!("expected record: {rec:?}").into());
        };
        id = outcome.item_id;
        let on = svc.handle_request(ClipboardRpcRequest::SetPrivateMode { enabled: true });
        assert!(matches!(on, ClipboardRpcResponse::Ok { .. }));
        let hidden = svc.handle_request(ClipboardRpcRequest::Search {
            query: HistoryQuery::default(),
        });
        assert!(matches!(hidden, ClipboardRpcResponse::History(h) if h.total_matched == 0));
        let get = svc.handle_request(ClipboardRpcRequest::GetItem {
            id,
            include_sensitive: false,
        });
        assert!(
            matches!(get, ClipboardRpcResponse::Error { code, .. } if code == "privacy_blocked")
        );
        let skipped = svc.handle_request(ClipboardRpcRequest::RecordText {
            text: "must not record".to_string(),
            mime: None,
            source_app: None,
            mime_hint: None,
        });
        assert!(matches!(
            skipped,
            ClipboardRpcResponse::Skipped {
                reason: SkipReason::PrivateMode
            }
        ));
        let export = svc.handle_request(ClipboardRpcRequest::Export {
            output_path: dir.join("blocked-export.json"),
            include_sensitive: false,
            include_deleted: false,
        });
        assert!(
            matches!(export, ClipboardRpcResponse::Error { code, .. } if code == "privacy_blocked")
        );
        let health = svc.health_snapshot();
        assert!(health.private_mode);
        assert!(!health.foreground_app_detection);
        assert!(health
            .warning
            .as_deref()
            .is_some_and(|w| w.contains("Foreground app detection")));
    }
    {
        let svc = ClipboardService::open_with_backend(&dir, policy.clone(), manual_backend())?;
        assert!(svc.health_snapshot().private_mode);
        let off = svc.handle_request(ClipboardRpcRequest::SetPrivateMode { enabled: false });
        assert!(matches!(off, ClipboardRpcResponse::Ok { .. }));
        let visible = svc.handle_request(ClipboardRpcRequest::Search {
            query: HistoryQuery::default(),
        });
        assert!(matches!(visible, ClipboardRpcResponse::History(h) if h.total_matched == 1));
        let cleaned = svc.handle_request(ClipboardRpcRequest::Cleanup);
        assert!(matches!(cleaned, ClipboardRpcResponse::Count { .. }));
    }

    let cleanup_dir = temp_dir("c002-cleanup");
    let cleanup_policy = ClipboardPolicy {
        encrypted_at_rest: false,
        retention_secs: 1,
        cleanup_interval_secs: 1,
        ..ClipboardPolicy::default()
    };
    {
        let svc = ClipboardService::open_with_backend(
            &cleanup_dir,
            cleanup_policy.clone(),
            manual_backend(),
        )?;
        let rec = svc.handle_request(ClipboardRpcRequest::RecordText {
            text: "will expire".to_string(),
            mime: None,
            source_app: None,
            mime_hint: None,
        });
        assert!(matches!(rec, ClipboardRpcResponse::Recorded(_)));
    }
    let store_path = cleanup_dir.join("clipboard-store.json");
    let mut doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&store_path)?)?;
    if let Some(items) = doc["history"]["items"].as_array_mut() {
        for item in items {
            item["updated_at"] = serde_json::json!(0);
        }
    }
    std::fs::write(&store_path, serde_json::to_vec(&doc)?)?;
    std::fs::set_permissions(&store_path, std::fs::Permissions::from_mode(0o600))?;
    {
        let svc =
            ClipboardService::open_with_backend(&cleanup_dir, cleanup_policy, manual_backend())?;
        let list = svc.handle_request(ClipboardRpcRequest::Search {
            query: HistoryQuery::default(),
        });
        assert!(matches!(list, ClipboardRpcResponse::History(h) if h.total_matched == 0));
    }

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&cleanup_dir);
    Ok(())
}

#[test]
fn c002_regex_search_limits_and_rejections() -> TestResult {
    let mut hist = ClipboardHistory::new();
    let policy = ClipboardPolicy::default();
    for text in ["alpha 123", "beta 456", "gamma"] {
        hist.record(
            ClipboardPayload::Text {
                text: text.to_string(),
                mime: "text/plain".to_string(),
            },
            None,
            false,
            &policy,
            100,
        )?;
    }
    let found = hist.search_checked(&HistoryQuery {
        query: r"^[a-z]+ \d{3}$".to_string(),
        regex: true,
        ..HistoryQuery::default()
    })?;
    assert_eq!(found.total_matched, 2);
    assert!(hist
        .search_checked(&HistoryQuery {
            query: "[".to_string(),
            regex: true,
            ..HistoryQuery::default()
        })
        .is_err());
    assert!(hist
        .search_checked(&HistoryQuery {
            query: "a".repeat(513),
            regex: true,
            ..HistoryQuery::default()
        })
        .is_err());
    Ok(())
}

#[test]
fn c002_large_image_payload_is_rejected_by_policy() -> TestResult {
    let mut hist = ClipboardHistory::new();
    let policy = ClipboardPolicy {
        max_item_bytes: 512,
        ..ClipboardPolicy::default()
    };
    let bytes = vec![0u8; 600];
    let result = hist.record(
        ClipboardPayload::Image {
            mime: "image/png".to_string(),
            width: Some(64),
            height: Some(64),
            data_b64: BASE64.encode(bytes),
            byte_len: 600,
        },
        Some("screenshot".to_string()),
        false,
        &policy,
        100,
    );
    assert!(matches!(result, Err(ClipboardError::CapacityExceeded(_))));
    Ok(())
}

#[test]
fn c002_import_rollback_sensitive_edit_and_favorite_order() -> TestResult {
    // Import must be atomic when snippet validation fails after history validation.
    let dir = temp_dir("c002-atomic");
    let export_path = dir.join("export.json");
    {
        let svc = ClipboardService::open_with_backend(
            &dir,
            ClipboardPolicy {
                cleanup_interval_secs: 0,
                ..ClipboardPolicy::default()
            },
            manual_backend(),
        )?;
        let rec = svc.handle_request(ClipboardRpcRequest::RecordText {
            text: "existing".to_string(),
            mime: None,
            source_app: None,
            mime_hint: None,
        });
        assert!(matches!(rec, ClipboardRpcResponse::Recorded(_)));
        let exp = svc.handle_request(ClipboardRpcRequest::Export {
            output_path: export_path.clone(),
            include_sensitive: false,
            include_deleted: false,
        });
        assert!(matches!(exp, ClipboardRpcResponse::Count { count: 1, .. }));
    }
    let mut doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&export_path)?)?;
    doc["snippets"] = serde_json::json!([{
        "id": "bad-regex",
        "name": "Bad Regex",
        "trigger": {"type": "regex", "pattern": "[unclosed"},
        "template": "x",
        "enabled": true,
        "require_confirmation": false,
        "word_boundary": false,
        "allowed_apps": [],
        "excluded_apps": [],
        "tags": []
    }]);
    let bad_import = dir.join("bad-snippet-import.json");
    std::fs::write(&bad_import, serde_json::to_vec(&doc)?)?;
    {
        let svc = ClipboardService::open_with_backend(
            &dir,
            ClipboardPolicy {
                cleanup_interval_secs: 0,
                ..ClipboardPolicy::default()
            },
            manual_backend(),
        )?;
        let result = svc.handle_request(ClipboardRpcRequest::Import {
            input_path: bad_import,
            include_sensitive: false,
        });
        assert!(
            matches!(result, ClipboardRpcResponse::Error { code, .. } if code == "invalid_regex")
        );
        let list = svc.handle_request(ClipboardRpcRequest::Search {
            query: HistoryQuery::default(),
        });
        assert!(matches!(list, ClipboardRpcResponse::History(h) if h.total_matched == 1));
        let snippets = svc.handle_request(ClipboardRpcRequest::ListSnippets);
        assert!(
            matches!(snippets, ClipboardRpcResponse::Snippets { snippets } if snippets.is_empty())
        );
    }

    // Sensitive stored items cannot be overwritten through text editing.
    let sensitive_dir = temp_dir("c002-sensitive-edit");
    {
        let policy = ClipboardPolicy {
            store_sensitive: true,
            cleanup_interval_secs: 0,
            ..ClipboardPolicy::default()
        };
        let svc = ClipboardService::open_with_backend(&sensitive_dir, policy, manual_backend())?;
        let rec = svc.handle_request(ClipboardRpcRequest::RecordText {
            text: "OPENAI_API_KEY=sk-1234567890abcdefghijklmnop".to_string(),
            mime: None,
            source_app: None,
            mime_hint: None,
        });
        let ClipboardRpcResponse::Recorded(outcome) = rec else {
            return Err(format!("expected stored sensitive record: {rec:?}").into());
        };
        let edit = svc.handle_request(ClipboardRpcRequest::UpdateText {
            id: outcome.item_id,
            text: "overwrite attempt".to_string(),
        });
        assert!(
            matches!(edit, ClipboardRpcResponse::Error { code, .. } if code == "privacy_blocked")
        );
        let item = svc.handle_request(ClipboardRpcRequest::GetItem {
            id: outcome.item_id,
            include_sensitive: true,
        });
        match item {
            ClipboardRpcResponse::Item(item) => match item.payload {
                ClipboardPayload::Text { text, .. } => {
                    assert!(text.contains("OPENAI_API_KEY"));
                }
                other => return Err(format!("unexpected payload: {other:?}").into()),
            },
            other => return Err(format!("unexpected item response: {other:?}").into()),
        }
    }

    // Favorite/pinned items sort before newer non-favorites.
    let mut hist = ClipboardHistory::new();
    let policy = ClipboardPolicy::default();
    let old = hist.record(
        ClipboardPayload::Text {
            text: "older pinned".to_string(),
            mime: "text/plain".to_string(),
        },
        None,
        false,
        &policy,
        100,
    )?;
    hist.set_favorite(old.item_id, true)?;
    hist.record(
        ClipboardPayload::Text {
            text: "newer plain".to_string(),
            mime: "text/plain".to_string(),
        },
        None,
        false,
        &policy,
        200,
    )?;
    let page = hist.search(&HistoryQuery::default());
    assert_eq!(page.items[0].preview, "older pinned");

    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_dir_all(&sensitive_dir);
    Ok(())
}
