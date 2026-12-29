//! Unified toolkit module catalog, filtering, config mapping, and allowlisted launch actions.

use ltk_core::{AppConfig, ModuleConfig};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Functional category displayed in the unified toolkit hub.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleCategory {
    /// Core infrastructure, diagnostics, and file search.
    CoreAndSearch,
    /// Clipboard history, text expansion, and privacy.
    Clipboard,
    /// Screenshots, preview, OCR, translation, and recording.
    ImageAndMedia,
    /// Window tiling, shortcuts, system tray, and touchpad gestures.
    DesktopAndInput,
    /// System fonts, scaling, rendering, and appearance.
    FontsAndAppearance,
    /// Local workflows, scripting sandbox, and todos.
    Automation,
    /// Device-to-device sharing (MTA native nearby transfer).
    Nearby,
}

impl ModuleCategory {
    /// Returns the Chinese display label for this category.
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::CoreAndSearch => "核心与搜索",
            Self::Clipboard => "剪贴板与文本",
            Self::ImageAndMedia => "图像与媒体",
            Self::DesktopAndInput => "桌面与输入",
            Self::FontsAndAppearance => "字体与外观",
            Self::Automation => "自动化",
            Self::Nearby => "设备与互传",
        }
    }

    /// Returns all categories in hub display order.
    pub fn all() -> &'static [ModuleCategory] {
        &[
            Self::CoreAndSearch,
            Self::Clipboard,
            Self::ImageAndMedia,
            Self::DesktopAndInput,
            Self::FontsAndAppearance,
            Self::Automation,
            Self::Nearby,
        ]
    }
}

/// Maintenance / readiness badge shown beside a module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleLifecycleTag {
    /// Core always-available runtime module.
    Core,
    /// Completed and in maintenance mode (no active feature expansion).
    Maintenance,
    /// Available on demand without a persistent background daemon.
    OnDemand,
    /// Requires the optional GNOME Shell 46 bridge extension.
    RequiresExtension,
    /// Standard toggleable module.
    Active,
}

impl ModuleLifecycleTag {
    /// Returns the concise Chinese badge label.
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::Core => "核心",
            Self::Maintenance => "已完成·维护中",
            Self::OnDemand => "按需启动",
            Self::RequiresExtension => "需桌面扩展",
            Self::Active => "可开关",
        }
    }
}

/// Fixed, compile-time allowlist of GUI/helper actions launchable from the hub.
///
/// Prevents arbitrary command execution: only known LinuxToolKit binaries with
/// fixed argument slices can be started.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HubAction {
    /// Opens the dedicated Slint system font settings window (`ltk-font-settings`).
    OpenFontSettings,
    /// Opens the Slint clipboard history panel (`ltk-clipboard panel`).
    OpenClipboardPanel,
    /// Navigates to the integrated local preview page (does not launch a process).
    OpenImagePreviewPage,
    /// Queries nearby sharing status (`ltk-daemon nearby status`).
    CheckNearbyStatus,
    /// Queries live search index health (`ltk-daemon search-health`).
    CheckSearchHealth,
    /// Queries GNOME window bridge status (`ltk-daemon window status`).
    CheckWindowStatus,
    /// Lists registered system tray items (`ltk-daemon tray list`).
    ListTrayItems,
    /// Probes screenshot portal availability (`ltk-image probe`).
    ProbeImagePortal,
    /// Lists local automation workflows (`ltk-daemon automation list`).
    ListWorkflows,
    /// Lists local todos (`ltk-daemon todo list`).
    ListTodos,
    /// Probes platform and desktop compatibility (`ltk-daemon probe-platform`).
    ProbePlatform,
    /// Probes touchpad hardware metadata and settings (`ltk-daemon touchpad probe`).
    ProbeTouchpad,
}

impl HubAction {
    /// Returns the exact allowlisted executable name and fixed argument list.
    /// An empty name marks a navigation-only action with no executable.
    pub fn command_spec(self) -> (&'static str, &'static [&'static str]) {
        match self {
            Self::OpenFontSettings => ("ltk-font-settings", &[]),
            Self::OpenClipboardPanel => ("ltk-clipboard", &["panel"]),
            Self::OpenImagePreviewPage => ("", &[]),
            Self::CheckNearbyStatus => ("ltk-daemon", &["nearby", "status"]),
            Self::CheckSearchHealth => ("ltk-daemon", &["search-health"]),
            Self::CheckWindowStatus => ("ltk-daemon", &["window", "status"]),
            Self::ListTrayItems => ("ltk-daemon", &["tray", "list"]),
            Self::ProbeImagePortal => ("ltk-image", &["probe"]),
            Self::ListWorkflows => ("ltk-daemon", &["automation", "list"]),
            Self::ListTodos => ("ltk-daemon", &["todo", "list"]),
            Self::ProbePlatform => ("ltk-daemon", &["probe-platform"]),
            Self::ProbeTouchpad => ("ltk-daemon", &["touchpad", "probe"]),
        }
    }

    /// Returns a Chinese label for the action button.
    pub fn label_zh(self) -> &'static str {
        match self {
            Self::OpenFontSettings => "打开字体设置",
            Self::OpenClipboardPanel => "打开剪贴板面板",
            Self::OpenImagePreviewPage => "打开本地预览",
            Self::CheckNearbyStatus => "查看互传状态",
            Self::CheckSearchHealth => "查看索引状态",
            Self::CheckWindowStatus => "查看窗口桥接",
            Self::ListTrayItems => "查看托盘项",
            Self::ProbeImagePortal => "探测截图权限",
            Self::ListWorkflows => "查看工作流",
            Self::ListTodos => "查看待办",
            Self::ProbePlatform => "刷新兼容探测",
            Self::ProbeTouchpad => "探测触摸板",
        }
    }

    /// Returns whether this action launches a persistent GUI window (spawn detached)
    /// rather than a short status command (capture stdout).
    pub fn is_gui_launch(self) -> bool {
        matches!(self, Self::OpenFontSettings | Self::OpenClipboardPanel)
    }
}

/// Static catalog entry for a LinuxToolKit feature module.
#[derive(Debug, Clone, Serialize)]
pub struct CatalogEntry {
    /// Stable module identifier matching `config.toml` and `ModuleRegistry`.
    pub id: &'static str,
    /// Chinese display title.
    pub title: &'static str,
    /// Short Chinese description of capabilities.
    pub description: &'static str,
    /// Functional category.
    pub category: ModuleCategory,
    /// Lifecycle / readiness tag.
    pub tag: ModuleLifecycleTag,
    /// Human-readable permission boundary explanation.
    pub permission_note: &'static str,
    /// Whether the user can toggle enable/disable for this module.
    pub toggleable: bool,
    /// Optional primary quick action button.
    pub action: Option<HubAction>,
    /// Keywords matched by the hub search box.
    pub keywords: &'static [&'static str],
}

/// Returns the authoritative LinuxToolKit module catalog in display order.
pub fn toolkit_catalog() -> &'static [CatalogEntry] {
    &[
        CatalogEntry {
            id: "core.health",
            title: "核心守护与健康遥测",
            description: "单实例锁、模块生命周期、版本化私有 IPC、日志脱敏与崩溃隔离。",
            category: ModuleCategory::CoreAndSearch,
            tag: ModuleLifecycleTag::Core,
            permission_note: "仅用户态 XDG 私有目录 (0700/0600)，无提权。",
            toggleable: false,
            action: Some(HubAction::ProbePlatform),
            keywords: &["core", "health", "daemon", "ipc", "核心", "守护", "健康"],
        },
        CatalogEntry {
            id: "search.index",
            title: "文件搜索与快速启动",
            description: "授权目录增量索引、Tantivy 全文检索、应用启动器、书签与本地 MCP。",
            category: ModuleCategory::CoreAndSearch,
            tag: ModuleLifecycleTag::Active,
            permission_note: "仅读取用户显式授权的目录，默认不暴露网络端口。",
            toggleable: true,
            action: Some(HubAction::CheckSearchHealth),
            keywords: &["search", "tantivy", "mcp", "launcher", "搜索", "索引", "启动"],
        },
        CatalogEntry {
            id: "clipboard.manager",
            title: "剪贴板历史与文本效率",
            description: "加密历史 (ChaCha20-Poly1305)、文本/图片/文件引用、搜索、收藏、私密模式与敏感自动过期。",
            category: ModuleCategory::Clipboard,
            tag: ModuleLifecycleTag::Active,
            permission_note: "本地加密保存，敏感条目默认短时过期，排除常见密码管理器。",
            toggleable: true,
            action: Some(HubAction::OpenClipboardPanel),
            keywords: &["clipboard", "paste", "snippet", "privacy", "剪贴板", "历史", "粘贴", "私密"],
        },
        CatalogEntry {
            id: "image.tools",
            title: "截图、预览、OCR 与翻译",
            description: "Portal 截图与长图拼接、标注脱敏、浮窗预览、离线 Tesseract OCR 与翻译工作台。",
            category: ModuleCategory::ImageAndMedia,
            tag: ModuleLifecycleTag::OnDemand,
            permission_note: "截图/录屏经 xdg-desktop-portal 授权；联网翻译默认关闭。",
            toggleable: true,
            action: Some(HubAction::OpenImagePreviewPage),
            keywords: &["image", "screenshot", "ocr", "translate", "record", "截图", "翻译", "录屏", "预览"],
        },
        CatalogEntry {
            id: "fonts.manager",
            title: "系统字体与高级排版",
            description: "中英文/等宽字体、字号与缩放、抗锯齿/Hinting、字距/字宽、冲突检测与配置备份恢复。",
            category: ModuleCategory::FontsAndAppearance,
            tag: ModuleLifecycleTag::Active,
            permission_note: "仅在用户点击应用时写入 GNOME/Fontconfig 托管块，保护原有配置。",
            toggleable: true,
            action: Some(HubAction::OpenFontSettings),
            keywords: &["font", "fonts", "gnome", "kde", "width", "hinting", "字体", "字号", "字宽", "字距"],
        },
        CatalogEntry {
            id: "tray.enhanced",
            title: "系统托盘增强",
            description: "SNI/AppIndicator 检测、托盘排序/折叠/隐藏、自定义别名与动作映射、配置导入导出。",
            category: ModuleCategory::DesktopAndInput,
            tag: ModuleLifecycleTag::RequiresExtension,
            permission_note: "不抢占既有 watcher；拖拽排序需可选 GNOME 46 桥接扩展。",
            toggleable: true,
            action: Some(HubAction::ListTrayItems),
            keywords: &["tray", "sni", "appindicator", "托盘", "图标", "折叠", "排序"],
        },
        CatalogEntry {
            id: "desktop.windows",
            title: "窗口分区与快捷键",
            description: "显示器工作区九宫格分区、工作区切换/移动与受控全局快捷键绑定。",
            category: ModuleCategory::DesktopAndInput,
            tag: ModuleLifecycleTag::RequiresExtension,
            permission_note: "需可选 GNOME 46 桥接扩展；锁屏/概览下拒绝操作，无 root。",
            toggleable: true,
            action: Some(HubAction::CheckWindowStatus),
            keywords: &["window", "tile", "workspace", "shortcut", "窗口", "分区", "快捷键", "工作区"],
        },
        CatalogEntry {
            id: "input.gestures",
            title: "触摸板与手势增强",
            description: "只读设备探测、原生 GNOME 触摸板设置、多指手势规则与应急停止 (Super+Shift+F12)。",
            category: ModuleCategory::DesktopAndInput,
            tag: ModuleLifecycleTag::RequiresExtension,
            permission_note: "默认关闭；不读取 evdev、不记录键盘输入、不破坏 libinput。",
            toggleable: true,
            action: Some(HubAction::ProbeTouchpad),
            keywords: &["touchpad", "gesture", "scroll", "inertia", "触摸板", "手势", "滚动", "惯性"],
        },
        CatalogEntry {
            id: "automation.engine",
            title: "工作流自动化与待办",
            description: "DAG 工作流、受限纯 Rust Lua 沙箱、权限预览、本地待办、重复规则与离线规划。",
            category: ModuleCategory::Automation,
            tag: ModuleLifecycleTag::OnDemand,
            permission_note: "命令/写入/网络默认拒绝，危险动作须显式授权与确认。",
            toggleable: true,
            action: Some(HubAction::ListWorkflows),
            keywords: &["automation", "workflow", "lua", "todo", "自动化", "工作流", "待办", "脚本"],
        },
        CatalogEntry {
            id: "nearby.mta",
            title: "MTA 原生跨品牌互传",
            description: "支持 vivo/OPPO/Xiaomi/Honor 等互传、双向不断网、自适应频段、BLE 发现与桌面接收确认。",
            category: ModuleCategory::Nearby,
            tag: ModuleLifecycleTag::Maintenance,
            permission_note: "默认关闭；受限 helper + 每用户 Polkit 规则，不扩大为任意 root。",
            toggleable: true,
            action: Some(HubAction::CheckNearbyStatus),
            keywords: &["nearby", "mta", "vivo", "oppo", "xiaomi", "ble", "p2p", "互传", "传输", "手机"],
        },
    ]
}

/// Returns whether a module is currently enabled in the unified `AppConfig`.
pub fn is_module_enabled(config: &AppConfig, module_id: &str) -> bool {
    if module_id == "core.health" {
        return true;
    }
    if let Some(m) = config.modules.get(module_id) {
        return m.enabled;
    }
    match module_id {
        "nearby.mta" => config.nearby.enabled,
        "fonts.manager" => config.fonts.enabled,
        "tray.enhanced" => config.tray.enabled,
        "input.gestures" => config.touchpad.enabled,
        "automation.engine" => config.automation.enabled,
        "clipboard.manager" => false,
        "search.index" => false,
        _ => false,
    }
}

/// Updates a module's enabled state in `AppConfig` while keeping legacy top-level flags in sync.
pub fn set_module_enabled(config: &mut AppConfig, module_id: &str, enabled: bool) -> bool {
    if module_id == "core.health" {
        return false;
    }
    let Some(entry) = toolkit_catalog().iter().find(|e| e.id == module_id) else {
        return false;
    };
    if !entry.toggleable {
        return false;
    }
    config
        .modules
        .entry(module_id.to_string())
        .or_insert_with(|| ModuleConfig {
            enabled,
            timeout_ms: 5_000,
        })
        .enabled = enabled;
    match module_id {
        "nearby.mta" => config.nearby.enabled = enabled,
        "fonts.manager" => config.fonts.enabled = enabled,
        "tray.enhanced" => config.tray.enabled = enabled,
        "input.gestures" => config.touchpad.enabled = enabled,
        "automation.engine" => config.automation.enabled = enabled,
        _ => {}
    }
    true
}

/// Filters the catalog by optional category and case-insensitive search query.
pub fn filter_catalog(category: Option<ModuleCategory>, query: &str) -> Vec<&'static CatalogEntry> {
    let q = query.trim().to_lowercase();
    toolkit_catalog()
        .iter()
        .filter(|entry| {
            if let Some(cat) = category {
                if entry.category != cat {
                    return false;
                }
            }
            if q.is_empty() {
                return true;
            }
            entry.id.to_lowercase().contains(&q)
                || entry.title.to_lowercase().contains(&q)
                || entry.description.to_lowercase().contains(&q)
                || entry.category.label_zh().to_lowercase().contains(&q)
                || entry.keywords.iter().any(|k| k.to_lowercase().contains(&q))
        })
        .collect()
}

/// Resolves an allowlisted executable path, accepting only regular non-symlink binaries
/// beside the current executable or under `/usr/bin`.
pub fn resolve_allowlisted_binary(name: &str) -> Option<PathBuf> {
    if name.is_empty() || name.contains('/') || name.contains('\\') || name == "." || name == ".." {
        return None;
    }
    let is_regular = |p: &Path| {
        std::fs::symlink_metadata(p)
            .map(|m| m.file_type().is_file())
            .unwrap_or(false)
    };
    if let Ok(exe) = std::env::current_exe() {
        if let Some(parent) = exe.parent() {
            let sibling = parent.join(name);
            if is_regular(&sibling) {
                return Some(sibling);
            }
        }
    }
    let system = Path::new("/usr/bin").join(name);
    if is_regular(&system) {
        return Some(system);
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_contains_unique_ids_and_mta_in_maintenance() {
        let mut seen = std::collections::HashSet::new();
        for entry in toolkit_catalog() {
            assert!(seen.insert(entry.id), "duplicate id: {}", entry.id);
        }
        let mta = toolkit_catalog()
            .iter()
            .find(|e| e.id == "nearby.mta")
            .unwrap_or_else(|| panic!("nearby.mta missing from catalog"));
        assert_eq!(mta.tag, ModuleLifecycleTag::Maintenance);
    }

    #[test]
    #[allow(clippy::unwrap_used)]
    fn image_catalog_action_is_navigation_only() {
        let entry = toolkit_catalog()
            .iter()
            .find(|entry| entry.id == "image.tools")
            .unwrap();
        let action = entry.action.unwrap();
        assert_eq!(action, HubAction::OpenImagePreviewPage);
        assert_eq!(action.label_zh(), "打开本地预览");
        assert_eq!(action.command_spec(), ("", &[] as &[&str]));
        assert!(!action.is_gui_launch());
        assert_eq!(
            HubAction::ProbeImagePortal.command_spec(),
            ("ltk-image", &["probe"] as &[&str])
        );
    }

    #[test]
    fn filter_matches_chinese_keywords_and_category() {
        let fonts = filter_catalog(None, "字体");
        assert!(fonts.iter().any(|e| e.id == "fonts.manager"));

        let desktop = filter_catalog(Some(ModuleCategory::DesktopAndInput), "");
        assert_eq!(desktop.len(), 3);
        assert!(desktop.iter().any(|e| e.id == "tray.enhanced"));
        assert!(desktop.iter().any(|e| e.id == "input.gestures"));
        assert!(desktop.iter().any(|e| e.id == "desktop.windows"));

        let none = filter_catalog(Some(ModuleCategory::Clipboard), "触摸板");
        assert!(none.is_empty());
    }

    #[test]
    fn module_toggle_syncs_top_level_flags_and_protects_core() {
        let mut cfg = AppConfig::default();
        assert!(is_module_enabled(&cfg, "core.health"));
        assert!(!set_module_enabled(&mut cfg, "core.health", false));
        assert!(!is_module_enabled(&cfg, "fonts.manager"));
        assert!(set_module_enabled(&mut cfg, "fonts.manager", true));
        assert!(cfg.fonts.enabled);
        assert!(is_module_enabled(&cfg, "fonts.manager"));

        assert!(set_module_enabled(&mut cfg, "nearby.mta", true));
        assert!(cfg.nearby.enabled);
        assert!(set_module_enabled(&mut cfg, "nearby.mta", false));
        assert!(!cfg.nearby.enabled);
    }
}
