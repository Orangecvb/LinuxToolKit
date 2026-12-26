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
- 去重：基于 `(kind, canonical payload)` 的 SHA-256 摘要；重复记录提升更新时间、递增 `use_count` 并移出回收站。
- 搜索与分页：按时间倒序支持子串、类型、收藏与回收站过滤；`offset` 上限 `10_000`，`limit` 范围 `1..=200`。
- 收藏与回收站：收藏项免受自动容量淘汰和过期清理；删除先进入回收站，可恢复或永久擦除。
- 默认容量与保留期限（可通过 `config.toml` 的 `[clipboard]` 节调整）：
  - `max_items = 500`
  - `max_item_bytes = 4 MiB`
  - `max_total_bytes = 32 MiB`（始终满足 `>= max_item_bytes`）
  - `retention_days = 30`
  - `recycle_retention_days = 7`
  - `store_sensitive = false`
  - `encrypted_at_rest = true`

## 隐私保护与文本扩展

### 隐私与安全边界

- 默认排除密码管理器与密钥环应用（内置规则及 `PrivacyConfig.excluded_apps`、`ClipboardConfig.extra_excluded_apps`）。
- 识别密码提示 MIME（如 `x-kde-passwordManagerHint`）、敏感路径（`~/.ssh/`、`.pem`、`.p12`、`.pfx`、`.env`、`id_ecdsa` 等）及高置信度凭据文本模式（`ltk_core::redact_text`）。
- 支持暂停/恢复记录与展开；`revoke_app` 将应用加入排除列表并回溯清除其所有历史与回收站条目。
- `copy_back` 拒绝回收站条目，并默认拒绝敏感条目（需显式 `allow_sensitive = true`）；临时文本使用 `Zeroizing<String>`。
- `get_item` 在未显式允许时擦除敏感条目的内容、预览与摘要。
- `export` 使用 `ltk_core::write_atomic_private_file`，导出文件权限 `0o600`，且不修改已存在父目录权限；默认不含敏感条目与回收站条目。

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
ltk-clipboard export /path/to/backup.json
ltk-clipboard revoke-app com.example.App
```
