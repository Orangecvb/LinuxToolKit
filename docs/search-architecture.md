# 文件搜索、快速启动与 MCP 规范

## 模块职责（`crates/ltk-search`）

- 文件索引（`index.rs`）：授权根目录递归扫描（仅索引普通文件与目录，跳过 FIFO/设备等特殊文件）、隐私排除过滤、`/proc/mounts` 网络挂载跳过、`(st_dev, st_ino)` 符号链接防循环、`notify 9`（Linux `inotify`）增量更新、`Rescan` 事件溢出重扫标记、原子索引持久化（`0o600` 临时文件 + `sync_all` + `rename`）、加载时按当前 `SearchPolicy` 过滤并支持损坏恢复重建。
- 检索引擎（`query.rs`）：支持 `filename`（子串）、`path`（全路径）、`fuzzy`（带间距惩罚子序列评分）与 `content`（每次读取前执行 `validate_authorized` 与 `is_file` 校验，限长 UTF-8 流式搜索，跳过含 NUL 字节的二进制文件）；支持分页（`offset`/`limit`）、合作式取消与超时控制（`content` 模式逐文件检查）。
- 全文索引选型：当前采用零额外磁盘倒排索引体积的流式受限检索（`BTreeMap` 内存索引 + 受限 `content` 读取）；100 万条目内存基准约 `505 MiB RSS` / `409–566 ms` 查询延迟。
- 应用启动器（`desktop.rs`）：解析 XDG `.desktop`（`Type=Application`，过滤 `Hidden`/`NoDisplay`，剥离 `%u/%U/%f/%F` 等字段码，按桌面 `id` 去重且用户目录覆盖系统目录），提供命令与书签模型；命令执行默认要求显式确认（`requires_confirmation = true`）。
- 本地 MCP 服务（`mcp.rs`）：仅通过 **stdio JSON-RPC 2.0** 暴露 `initialize`、`tools/list`、`tools/call`，默认**不监听任何网络端口**。暴露工具：`ltk_search_files`、`ltk_list_apps`、`ltk_preview_file`。非法 `mode` 返回 JSON-RPC `-32602`。

## 权限与安全边界

- `SearchPolicy::from_roots` 对 `authorized_roots` 与 `excluded_dirs` 执行 `canonicalize`；`validate_authorized` 校验候选路径位于授权根目录内、非隐私排除目录、非禁用网络挂载且为普通文件，拒绝 `../` 越界、符号链接逃逸与 TOCTOU 替换。
- 离线或缺失的根目录在 `IndexStats.offline_roots` 中明确返回，不挂死扫描。
- 网络文件系统（`nfs`/`nfs4`/`cifs`/`smbfs`/`sshfs`/`fuse.rclone`/`fuse.gvfsd-fuse` 等）默认跳过且不挂载监听。

## CLI 用法

```bash
# 扫描授权目录并原子保存索引
cargo run -p ltk-search -- --root ~/Documents --index-file ~/.local/state/linuxtoolkit/index.json index

# 检索（mode: filename | path | fuzzy | content）
cargo run -p ltk-search -- --root ~/Documents query "report" --mode fuzzy --limit 20

# 列出桌面应用（自动按 ID 去重）
cargo run -p ltk-search -- apps "files" --limit 10

# 安全预览授权文件
cargo run -p ltk-search -- --root ~/Documents preview ~/Documents/readme.md --max-bytes 4096

# 启动本地 stdio MCP 服务
cargo run -p ltk-search -- --root ~/Documents mcp-stdio

# 运行内存索引与 P50/P95 延迟基准
cargo run --release -p ltk-search -- bench-index --count 1000000
```
