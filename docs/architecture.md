# 架构与接口规范

## 工作区约束

- `unsafe_code = "forbid"`、`missing_docs = "warn"`、`clippy::unwrap_used = "warn"`、`clippy::expect_used = "warn"`。
- 统一许可证 `GPL-3.0-only`（219 个解析依赖包均无缺失且兼容）。
- 无 Electron/WebView、无 Windows 目标代码、默认不请求提权或常驻高权限服务。
- `dev` profile 默认 `debug = "line-tables-only"`；`release` profile 使用 `lto = "thin"`、`codegen-units = 1`、`strip = "symbols"`。

## 运行时目录（XDG）

由 `ltk_core::AppPaths` 解析，支持 `LTK_CONFIG_DIR` / `LTK_DATA_DIR` / `LTK_CACHE_DIR` / `LTK_STATE_DIR` / `LTK_RUNTIME_DIR` 绝对路径覆盖。缺失 `XDG_RUNTIME_DIR` 时拒绝回退至共享 `/tmp`。所有受管目录为 `0o700`，配置文件、索引文件、锁文件与 IPC socket 为 `0o600`。

## 原子安全写入（`ltk_core::safe_fs::write_atomic_private`）

- 使用 `getrandom` 生成 128-bit 随机后缀临时文件名，通过 `OpenOptions::create_new(true).mode(0o600)` 独占创建（无 umask 暴露窗口、无同进程/跨进程碰撞）。
- 执行文件 `sync_all` -> `rename` -> 父目录 `sync_all`；任一步失败立即清理临时文件。
- 复用于 `ConfigStore`（配置与迁移备份）、`FileIndex`、`CommandStore` 与 `BookmarkStore`。

## 配置格式与迁移

- 文件：`$XDG_CONFIG_HOME/linuxtoolkit/config.toml`（当前 `schema_version = 2`）。
- 含 `[general]`、`[privacy]`、`[search]`（`authorized_roots`、`enable_fulltext`）及 `[modules.*]`。
- 旧版（v1）先生成带 SHA-256 短哈希的 `config.v1.<hash>.bak.toml` 备份，再迁移写入 v2；损坏或未来版本拒绝覆盖原文件。

## IPC 帧协议与服务端保护

- 传输：Unix Domain Socket（`daemon.sock`，权限 `0o600`）。
- 帧头（10 字节大端）：`LTKI` 魔数 + `u16` 版本（`1`）+ `u32` 载荷长度（上限 `1 MiB`）。
- 载荷：UTF-8 JSON（支持 `Ping`、`GetStatus`、`StartModule`、`StopModule`、`SearchFiles`、`TriggerRescan`、`SpawnWorker`、`StopWorker`、`Shutdown`）。
- 服务端保护：并发连接上限 `64`（`Semaphore`）、单帧读超时 `5 s`、单帧写超时 `5 s`、非法魔数/版本错配/超限载荷直接拒绝。

## 守护进程内置模块

- `core.health`：实时健康遥测模块，统计运行时间与已服务 IPC 请求数。
- `search.index`（依赖 `core.health`）：接入真实 `ltk_search::LiveSearchService`（紧凑元数据索引 + 持久化 Tantivy 全文索引 + `inotify` 后台合并监听），停止模块即销毁监听线程并落盘。

## 单实例与工作进程监督

- `SingleInstanceLock` 基于 `flock(2)`，`Drop` 时显式执行 `flock(Unlock)` 防止并发 `fork` 窗口残留锁。
- `WorkerSupervisor` 按需拉起 `ltk-worker`，默认 `max_restarts = 3` / `window_secs = 60` 指数退避与熔断。

## 日志脱敏

`RedactingMakeWriter` 在写入 stderr 前对 Bearer 令牌、`api_key`/`password`/`token`/`secret`/`private_key`、常见前缀密钥与 PEM 私钥块统一脱敏。
