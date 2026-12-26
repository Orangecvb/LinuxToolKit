# 文件搜索、快速启动与 MCP 规范

## 索引与检索（`crates/ltk-search`）

- 紧凑元数据索引（`index.rs`）：单连续 `path_arena: Vec<u8>` + 固定长 `CompactRecord`（按 `flags` 标记目录与软删墓碑），无损保存 Unix 原始路径字节（支持非 UTF-8 文件名）；仅索引普通文件与目录（跳过 FIFO/设备/套接字等特殊文件），`(st_dev, st_ino)` 防符号链接循环，基于 `/proc/mounts` `MountSnapshot` 识别本地、可移动介质与网络挂载变化；支持 `save_atomic`（`write_atomic_private`）、策略指纹（SHA-256）、`load_or_recover`（损坏文件隔离至 `.corrupt-*` 而非静默覆盖）及启动增量对账（`reconcile_roots`）。
- 唯一写入权威与互斥锁（`IndexWriterLock`）：基于 `flock(2)`（`0o600`）阻止多进程并发写入同一索引；CLI（`index`/`query`）与 MCP（`mcp-stdio`）优先通过 `--daemon-socket`（或自动发现运行中守护进程 socket）访问 `ltk-daemon` 托管的共享索引，独立写入模式必须持有写锁。
- 实时监听服务（`LiveSearchService`）：先注册内核 `inotify` 监听并缓冲事件，再加载与增量对账，最后消费缓冲事件消除初扫到监听的遗漏窗口；后台线程 50ms 事件合并、新建/移入目录递归扫描、目录删除/重命名返回全部下属普通文件同步清除 Tantivy 文档、每 5s 检测完整挂载表变化（本地/可移动/网络/离线/重挂载）、`Rescan` 溢出重扫、定期与退出原子落盘。
- 健康状态与错误处理（`IndexHealthStatus`）：显式区分 `Healthy` / `Degraded` / `Recovering` / `Failed`，记录 `last_error`、`consecutive_failures`、`pending_sync`、`offline_roots`、`root_states` 与 `writer_lock_held`；对瞬时写入/同步/落盘失败执行有限重试（最多 3 次退避），异常时绝不虚报健康，可通过 `ltk-daemon search-health`（IPC `GetSearchHealth`）查询。
- 持久化全文索引（`fulltext.rs`）：基于 **Tantivy `0.27.0`**（`MmapDirectory`，默认 15 MiB 写堆上限，含 `path_bytes` 原始字节字段）；目录带 `.ltk-fulltext.marker.json` 归属标记（schema v2），拒绝非空外部目录、符号链接目录、权限不足及写锁冲突；损坏或版本不兼容的**自有**目录采用原子重命名隔离（`.corrupt-<ts>-<rand>`），禁止对用户路径执行 `remove_dir_all`；提供 `purge_unauthorized` 清理权限撤销或新增排除目录后的旧文档。
- 检索引擎与分页（`query.rs` / `policy.rs`）：`filename`、`path`、`fuzzy`（零分配字节级间距惩罚评分）直接扫描紧凑 `path_arena`；`content` 优先路由至 Tantivy 倒排索引。统一硬上限：`MAX_QUERY_LEN = 512`、`MAX_QUERY_TERMS = 16`、`MAX_SEARCH_OFFSET = 10,000`、`MAX_SEARCH_LIMIT = 200`、`MAX_FULLTEXT_CANDIDATES = 5,000`；全文检索采用扩展窗口过滤并返还 `total_is_exact`，避免高分撤权文档导致漏页或泄露敏感数量。
- 内核级 TOCTOU 防护（`safe_open.rs`）：通过 `rustix::fs::openat2` 执行 `RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV` 与 `O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC`，打开后 `fstat` 校验 `is_file()` 并直接从已打开描述符读取。

## 应用启动、命令与书签（`desktop.rs`）

- 按 XDG 规范逆序解析 `XDG_DATA_DIRS` 与 `XDG_DATA_HOME/applications`，按桌面 `id` 去重且用户目录覆盖系统目录；过滤 `Hidden`/`NoDisplay` 并剥离 `%u/%U/%f/%F` 等字段码。
- `CommandStore` 与 `BookmarkStore` 使用 `write_atomic_private` 持久化（`0o600`）。
- `launch_desktop_entry`、`run_command_item`、`open_bookmark` 均直接 `Command::new`（不经 shell）且强制校验显式确认（`--confirm` / `confirmed == true`）。

## 本地 stdio MCP 服务（`mcp.rs`）

- 严格仅通过 **stdio JSON-RPC 2.0** 提供服务，不监听任何网络端口。
- 支持 `initialize`、`notifications/initialized`、`ping`、`notifications/cancelled`、`tools/list`、`tools/call`。
- 单会话并发（最多 `16` 个在途调用），`Semaphore` 许可**在阻塞任务实际退出后才释放**；超时通过看门狗触发协作取消（`CancellationSource`）而非丢弃线程；拒绝重复在途请求 ID（`-32600`），所有错误响应精确关联请求 `id`；stdin EOF/异常断开时立即取消全部在途任务并在有界宽限期内退出。
- 行长度上限 `256 KiB`（超长自动排空至换行不破坏帧边界）+ 严格参数校验（`-32602`）+ 畸形 JSON 恢复（`-32700`）+ 超时控制（默认 `5 s`，`10..=30000 ms`）。
- 支持通过 `--daemon-socket` 将 `ltk_search_files` 委托至 `ltk-daemon` 共享权威索引。
- 暴露工具：`ltk_search_files`、`ltk_list_apps`、`ltk_preview_file`（均受 `SearchPolicy` 与 `openat2` 约束）。

## 实测基准（release）

- 1,000,000 真实磁盘文件（ext4/NVMe，1,001,001 条目含目录）：全量扫描 `4,142 ms`（含原子落盘 `5,477 ms`），持久化 JSON 文件 `386.5 MiB`（`405,223,937` B）；内存检索 `filename` `28 ms`（1 命中）、`path` `113 ms`（1,001 命中）、`fuzzy` `40 ms`（1,270 命中）。
- 1,000,000 条目合成紧凑内存索引：构建 `145 ms`、`RSS 90,580 KiB`、`PSS 88,627 KiB`、`filename` P50/P95 `19/19 ms`、`path` `43/45 ms`、`fuzzy` `80/83 ms`。
- 守护进程（`ltk-daemon` release 空闲基线）：启动 `12.28 ms`、`RSS 7,952 KiB`、`PSS 5,731 KiB`、`CPU 0.0%`、IPC Ping P50/Max `4.82 / 10.34 ms`。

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
