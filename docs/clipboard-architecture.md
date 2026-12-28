# 剪贴板与文本效率架构

`crates/ltk-clipboard` 提供剪贴板历史管理、文本扩展、隐私保护、本地加密持久化以及桌面剪贴板后端能力探测。该模块以按需启用方式接入 `ltk-daemon`（模块 ID：`clipboard.manager`，依赖：`core.health`），同时提供独立 CLI `ltk-clipboard`。

## 能力与后端策略

`backend::probe_clipboard_backend()` 通过 `ltk-platform` 与 `wayland-client` 实时探测当前桌面会话的剪贴板协议与工具：

| 后端类型 | 触发条件 | 被动监听 | 直接读写 |
|---|---|---|---|
| `WlrDataControl` | Wayland 合成器暴露 `zwlr_data_control_manager_v1` 或 `ext_data_control_manager_v1`，且 `PATH` 中存在可执行 `wl-paste` / `wl-copy` | 协议支持（后台监听循环待接入） | 支持（带 5s 超时与管道并发排空） |
| `X11Selection` | X11 会话且 `PATH` 中存在可执行 `xclip` 或 `xsel` | 协议支持（后台监听循环待接入） | 支持（带 5s 超时与管道并发排空） |
| `PortalSessionRequired` | Wayland 无 data-control 协议，但存在 `org.freedesktop.portal.Clipboard`（例如 GNOME Shell 46） | 不支持 | 不支持（返回明确告警与 `backend_unavailable`） |
| `ManualOnly` | 缺失可用协议或命令行工具，或无图形会话 | 不支持 | 不支持 |

在不支持被动监听的 Wayland 合成器上，模块不绕过桌面安全权限，而在健康快照与调用错误中明确返回原因说明，仅通过显式 CLI/IPC 指令记录与检索历史。

## 数据模型与容量策略

- 支持三类内容：`text`（UTF-8 文本与 MIME）、`image`（受限 base64 图片，校验 `image/*` MIME 与编码前后长度）、`file_refs`（`text/uri-list` 解析与 percent 解码）。
- 条目支持收藏/置顶、用户自定义标签（最多 128 字符）、文本编辑和可配置安全预览长度（默认 120 字符，16..=1000）。
- 去重：基于 `(kind, canonical payload)` 的 SHA-256 摘要；重复记录提升更新时间、递增 `use_count` 并移出回收站。
- 搜索与分页：按时间倒序支持子串或受限正则、类型、收藏与回收站过滤；正则输入限 512 字节、编译大小限 64 KiB；`offset` 上限 `10_000`，`limit` 范围 `1..=200`。
- 收藏与回收站：收藏项免受自动容量淘汰和过期清理；删除先进入回收站，可恢复或永久擦除。可配置为仅持久化收藏项（非收藏仅保留当前会话内存）。
- 默认容量与保留期限（可通过 `config.toml` 的 `[clipboard]` 节调整）：
  - `max_items = 500`
  - `max_item_bytes = 4 MiB`
  - `max_total_bytes = 32 MiB`（始终满足 `>= max_item_bytes`）
  - `retention_days = 30`
  - `recycle_retention_days = 7`
  - `store_sensitive = false`
  - `encrypted_at_rest = true`

### 配置项（`[clipboard]`）

在原有 `max_items`、`max_item_bytes`、`max_total_bytes`、保留期、排除应用、`store_sensitive` 与 `encrypted_at_rest` 基础上，新增：

- `preview_max_chars`（默认 120，限制 16..=1000）：存储预览长度。
- `cleanup_interval_minutes`（默认 60，0 关闭周期任务）：启动清理与周期清理间隔；daemon 使用取消令牌停止该任务。
- `persist_favorites_only`（默认 false）：仅持久化收藏项，非收藏仅保留当前会话内存。
- `notifications_enabled` / `notification_preview`（默认 false）：可选 `notify-send` 通知及是否允许脱敏预览。
- `shortcut_toggle` / `shortcut_previous` / `shortcut_next` / `shortcut_private`：快捷键配置/提示值；GNOME 46 Wayland 下由 `shortcuts` 命令报告全局注册能力，面板可通过 `panel --toggle/--previous/--next/--private-mode` 接收桌面自定义快捷键调用。

## 隐私保护与文本扩展

### 隐私与安全边界

- 默认排除密码管理器与密钥环应用（内置规则及 `PrivacyConfig.excluded_apps`、`ClipboardConfig.extra_excluded_apps`）。
- 识别密码提示 MIME（如 `x-kde-passwordManagerHint`）、敏感路径（`~/.ssh/`、`.pem`、`.p12`、`.pfx`、`.env`、`id_ecdsa` 等）及高置信度凭据文本模式（`ltk_core::redact_text`）。
- 支持暂停/恢复记录与展开；私密模式额外隐藏历史、阻止读取/导出并抑制剪贴板内容通知，状态持久化，重启后仍保持。
- 启动时与按配置间隔（`cleanup_interval_minutes`）执行容量/保留期清理，并可显式执行 `cleanup`。
- 可选桌面通知（默认关闭）：仅在显式启用后调用 `notify-send`；默认不包含预览，启 `notification_preview` 时仅使用已脱敏且受限的预览。
- `revoke_app` 将应用加入排除列表并回溯清除其所有历史与回收站条目。
- `copy_back` 拒绝回收站条目，并默认拒绝敏感条目（需显式 `allow_sensitive = true`）；临时文本使用 `Zeroizing<String>`。
- `get_item` 在未显式允许时擦除敏感条目的内容、预览与摘要。
- `export` 使用 `ltk_core::write_atomic_private_file`，导出文件权限 `0o600`，且不修改已存在父目录权限；默认不含敏感条目与回收站条目，只有用户显式发起的导出命令/面板按钮才会生成文件。
- `import` 仅接受普通非符号链接文件，限格式版本、JSON 大小、条目/字节容量、图片 base64 与 MIME 及标签长度；默认不导入敏感条目，损坏或越界输入拒绝且不改变现有历史。
- 当前被动监听不具备可信的逐事件前台应用身份；健康快照标记 `foreground_app_detection=false`。固定 `watch --source-app` 标签被忽略并提示。实际应用排除列表非空（包括默认列表）时，来源缺失或为空的被动捕获在读取 MIME 或数据前返回 `unknown_source_with_exclusions`，默认不会静默记录。启动监听前检查当前排除列表，非空且无实时来源直接拒绝启动；运行中新增排除时，服务在探测 MIME 前拒绝捕获并停止监听。Wayland 的 `wl-paste --watch` 外部辅助进程在事件转发阶段本身可能接收选择数据，本项目不能保证配置变化的那个事件在辅助进程内完全未接收；因此有排除规则时不启动该辅助进程。具有明确实时来源的调用仍按排除/MIME/内容规则处理；排除列表为空时未知来源仍依赖 MIME 密码提示与内容规则，不能声称精确应用识别。手工 `RecordText/RecordFileRefs/RecordImage` 保留正常显式输入及原有隐私限制。

### 文本扩展引擎

- 触发方式：Unicode/CJK 安全的字面量前缀（`prefix`）与自动锚定行尾的受限正则（`regex`，编译与 DFA 大小上限 `64 KiB`）。
- 防误触发与输入法保护：字面量触发默认启用词边界检查；`ime_composing = true`（如 `fcitx5`/`ibus` 预编辑中）、`is_password_field = true` 或目标应用被排除时拒绝展开。
- 确认门控：短语设置 `require_confirmation = true` 时，未确认前返回 `needs_confirmation` 与预览。
- 安全变量：支持 `{{date}}`、`{{time}}`、`{{datetime}}`、`{{clipboard}}`（仅最新非敏感文本）、`{{cursor}}`、`{{var:name}}`、白名单环境变量 `{{env:USER|HOME|LANG|HOSTNAME}}` 以及正则捕获组（`$1`、`${name}`）。
- 输出限制：展开结果硬上限 `MAX_EXPANDED_BYTES = 256 KiB`，防止模板放大导致内存耗尽。

## 存储安全与单写者权威

- 存储位于 `$XDG_STATE_HOME/linuxtoolkit/clipboard/`：
  - `clipboard.lock`：非阻塞排他 `flock(2)` 锁（`0o600`，`O_NOFOLLOW`），防止 daemon 与独立 CLI 并发竞争写入。
  - `clipboard-store.enc.json`：使用 `ChaCha20-Poly1305` AEAD 加密存储（`0o600`，原子替换，拒绝符号链接）。
  - `clipboard.key`：`0o600` 对称主密钥文件（内存中以 `Zeroizing` 持有；密钥轮换先写新密钥并尝试保存密文，失败时自动回滚旧密钥）。
- 损坏恢复：密文解密或 JSON 解析失败时将损坏文件隔离至同级 `.corrupt-<ts>-<nonce>` 文件并在健康状态中记录错误，不静默覆盖；`PermissionDenied` 与瞬态 I/O 错误直接上抛。
- daemon IPC：`Command::ClipboardCall` 与 `Command::GetClipboardHealth` 在 `tokio::task::spawn_blocking` 中执行，避免阻塞异步运行时线程。注意当前 IPC 单帧上限为 `1 MiB`，经 daemon 传输的载荷需小于该限制。

## 桌面面板与托盘入口

`ltk-clipboard panel`（需构建 `--features desktop-gui`）提供纯 Rust Slint 历史面板，并在可用时注册 StatusNotifierItem 托盘图标；不引入 JavaScript 扩展或提权。面板支持：

- 历史列表与当前条目高亮、文本/图片/文件引用预览、置顶/取消置顶、自定义标签、文本编辑、普通与正则搜索。
- 图片预览在后台线程经解码尺寸/内存上限约束后异步生成，并以 512 px 缩略图显示；大图不会阻塞界面。
- 托盘左键或菜单“打开/隐藏剪贴板历史”显示/隐藏面板，菜单可切换私密模式、退出；同一用户运行时通过 `$XDG_RUNTIME_DIR/linuxtoolkit/clipboard-panel.sock`（`0o600`）接收 `toggle`/`show`/`hide`/`previous`/`next`/`private`/`refresh`/`quit`。
- 面板内列表支持方向键前后循环、Enter 确认复制、Delete 删除、F2 保存文本编辑、P 置顶；标签与导入/导出通过对应控件完成。
- 复制操作使用纯 Rust `arboard` 在 X11/XWayland 兼容路径写入文本或图片，并在界面明确提示：GNOME 46 Wayland 不允许后台注入直接粘贴，必须切换到目标应用按 Ctrl+V（终端通常为 Ctrl+Shift+V）手动粘贴；不绕过合成器权限。X11/wl-clipboard 直接粘贴边界保持探测结果，不伪造支持。
- GNOME 46 Wayland 未暴露 `org.freedesktop.portal.GlobalShortcuts`（实测 `unavailable`），应用无法自行注册全局快捷键；用户可将桌面自定义快捷键绑定到 `ltk-clipboard panel --toggle`。`ltk-clipboard shortcuts` 输出配置值、实际全局注册能力、`panel --toggle/--previous/--next/--private-mode` 控制命令和复制回退说明；配置中的快捷键字符串作为桌面自定义快捷键绑定提示。
- 面板进程退出/关闭后托盘图标随进程释放；`ltk-daemon` 的 `clipboard.manager` 停止时取消定时清理任务并释放服务与写锁，不保留专属监听资源。
- 面板使用 Slint Wayland 后端验证 GNOME Wayland/XWayland；纯 X11 或 KDE Wayland 的窗口后端与交互尚未验证，后端探测、CLI 记录/检索及 X11 剪贴板回退保留适配边界，不宣称面板全桌面一致。
- 面板以 `--standalone` 启动时持有单写者 `flock`，此时 daemon 的 clipboard 模块会因锁冲突无法启动；多进程共享请先启动 daemon 再启动面板。

## 统一工具箱剪贴板页

`ltk-hub` 的「剪贴板」页通过本配置的 daemon 套接字读取历史摘要，不自行启动守护进程、打开存储或读取系统剪贴板。可按内容（子串或正则）、条目类型、收藏、回收站筛选和翻页，也可收藏、移入回收站、恢复和切换私密模式。私密模式的显示以服务状态为准；此时隐藏历史，敏感条目也不会在普通模式下显示内容。

服务未运行时页面会提示，不会改用其他配置的数据。专用面板和命令行提供更多剪贴板操作，Hub 不提供批量清空或彻底删除。

## CLI 接口

```bash
# 探测当前会话剪贴板后端能力
ltk-clipboard probe

# 通过运行中的 ltk-daemon 访问共享剪贴板存储
ltk-clipboard health
ltk-clipboard record-text "hello" --source-app org.gnome.Terminal
ltk-clipboard list "hello"
ltk-clipboard snippet add sig "Signature" ";sig" "Regards, {{var:name}}" --confirm
ltk-clipboard snippet expand "hello ;sig" --ime-composing

# 独立单写者模式（与 daemon 共用目录时会因锁冲突失败）
ltk-clipboard --standalone --state-dir /path/to/state health
ltk-clipboard label 12 "工作"
ltk-clipboard edit-text 12 "更新后的文本"
ltk-clipboard list 'alpha\s+\d+' --regex
ltk-clipboard private-mode
ltk-clipboard private-mode --off
ltk-clipboard import /path/to/backup.json
ltk-clipboard cleanup
ltk-clipboard shortcuts
ltk-clipboard export /path/to/backup.json
ltk-clipboard revoke-app com.example.App
ltk-clipboard panel
ltk-clipboard panel --toggle
ltk-clipboard panel --previous
ltk-clipboard panel --next
ltk-clipboard panel --private-mode
```
