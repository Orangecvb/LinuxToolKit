# 文件搜索、快速启动与 MCP 规范

## 索引与检索（`crates/ltk-search`）

- 紧凑元数据索引（`index.rs`）：单连续 `path_arena: Vec<u8>` + 固定长 `CompactRecord`（按 `flags` 标记目录与软删墓碑），仅索引普通文件与目录（跳过 FIFO/设备/套接字等特殊文件），`(st_dev, st_ino)` 防符号链接循环，跳过 `/proc/mounts` 网络挂载；支持 `save_atomic`（`write_atomic_private`）、重载按当前 `SearchPolicy` 过滤及损坏重建。
- 实时监听服务（`LiveSearchService`）：`start()` 同步等待内核 `inotify_add_watch` 就绪后返回；后台线程 50ms 事件合并、新建/移入目录递归扫描、重命名/删除同步、每 5s 检查 `/proc/mounts` 变化、`Rescan` 溢出自动全量重扫、定期与退出原子落盘，同步驱动 Tantivy 增量提交。
- 持久化全文索引（`fulltext.rs`）：基于 **Tantivy `0.27.0`**（`MmapDirectory`，默认 15 MiB 写堆上限），支持增量 upsert/delete、二进制 NUL 跳过、大小限制、逐文档取消/超时与损坏重建恢复。
- 检索引擎（`query.rs`）：`filename`、`path`、`fuzzy`（零分配字节级间距惩罚评分）直接扫描紧凑 `path_arena`；`content` 优先路由至 Tantivy 持久化倒排索引，无全文索引时使用 `openat2` 受限回退读取。
- 内核级 TOCTOU 防护（`safe_open.rs`）：通过 `rustix::fs::openat2` 执行 `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV` 与 `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`，打开后 `fstat` 校验 `is_file()` 并直接从已打开描述符读取。

## 应用启动、命令与书签（`desktop.rs`）

- 按 XDG 规范逆序解析 `XDG_DATA_DIRS` 与 `XDG_DATA_HOME/applications`，按桌面 `id` 去重且用户目录覆盖系统目录；过滤 `Hidden`/`NoDisplay` 并剥离 `%u/%U/%f/%F` 等字段码。
- `CommandStore` 与 `BookmarkStore` 使用 `write_atomic_private` 持久化（`0o600`）。
- `launch_desktop_entry`、`run_command_item`、`open_bookmark` 均直接 `Command::new`（不经 shell）且强制校验显式确认（`--confirm` / `confirmed == true`）。

## 本地 stdio MCP 服务（`mcp.rs`）

- 严格仅通过 **stdio JSON-RPC 2.0** 提供服务，不监听任何网络端口。
- 支持 `initialize`、`notifications/initialized`、`ping`、`notifications/cancelled`、`tools/list`、`tools/call`。
- 单会话并发（最多 `16` 个在途调用）+ 串行化 stdout 写入 + 行长度上限 `256 KiB` + 严格参数校验（非法类型/范围/`mode` 返回 `-32602`）+ 畸形 JSON 恢复（`-32700`）+ 超时控制（默认 `5 s`）+ 在途请求真实取消。
- 暴露工具：`ltk_search_files`、`ltk_list_apps`、`ltk_preview_file`（均受 `SearchPolicy` 与 `openat2` 约束）。

## 实测基准（release）

- 20,000 真实磁盘文件（20,201 条目）扫描 + 原子写入：`100 ms`。
- 1,000,000 条目紧凑内存索引：构建 `159 ms`、`RSS 90,344 KiB`、`PSS 88,322 KiB`、`filename` P50/P95 `18/18 ms`、`path` `46/46 ms`、`fuzzy` `91/91 ms`。

## CLI 用法

```bash
# 索引（紧凑元数据 + 可选 Tantivy 全文）
ltk-search --root ~/Documents --index-file ~/.local/state/linuxtoolkit/index.json --fulltext-dir ~/.local/state/linuxtoolkit/tantivy index

# 检索（filename | path | fuzzy | content）
ltk-search --root ~/Documents --index-file ~/.local/state/linuxtoolkit/index.json --fulltext-dir ~/.local/state/linuxtoolkit/tantivy query "wayland" --mode content

# 应用、命令与书签
ltk-search apps "files" --limit 10
ltk-search launch-app <id> --confirm
ltk-search commands list|add|remove|run ...
ltk-search bookmarks list|add|remove|open ...

# 安全预览与实时 stdio MCP 服务
ltk-search --root ~/Documents preview ~/Documents/readme.md --max-bytes 4096
ltk-search --root ~/Documents --index-file ~/.local/state/linuxtoolkit/index.json --fulltext-dir ~/.local/state/linuxtoolkit/tantivy mcp-stdio

# 与守护进程共享实时索引
ltk-daemon start-module core.health
ltk-daemon start-module search.index
ltk-daemon search "wayland" --mode content
ltk-daemon rescan
```
