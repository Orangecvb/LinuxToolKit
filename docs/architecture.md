# 架构与接口规范

## 工作区约束

- `unsafe_code = "forbid"`、`missing_docs = "warn"`、`clippy::unwrap_used = "warn"`、`clippy::expect_used = "warn"`。
- 统一许可证 `GPL-3.0-only`。
- 无 Electron/WebView、无 Windows 目标代码、默认不请求提权或常驻高权限服务。
- `dev` profile 默认 `debug = "line-tables-only"`；`release` profile 使用 `lto = "thin"`、`codegen-units = 1`、`strip = "symbols"`。

## 运行时目录（XDG）

由 `ltk_core::AppPaths` 解析，支持 `LTK_CONFIG_DIR` / `LTK_DATA_DIR` / `LTK_CACHE_DIR` / `LTK_STATE_DIR` / `LTK_RUNTIME_DIR` 绝对路径覆盖。缺失 `XDG_RUNTIME_DIR` 时拒绝回退至共享 `/tmp`。

所有受管目录创建为 `0o700`；配置文件与锁文件为 `0o600`；IPC socket 为 `0o600`。

## 配置格式与迁移

- 文件：`$XDG_CONFIG_HOME/linuxtoolkit/config.toml`
- 当前 `schema_version = 2`
- 写入流程：写同目录临时文件 -> `chmod 0o600` -> `sync_all` -> 原子 `rename`。
- 迁移流程：旧版（v1）先生成带 SHA-256 短哈希的 `config.v1.<hash>.bak.toml` 备份，再迁移写入 v2。
- 拒绝策略：损坏 TOML 或缺失 `schema_version` 返回错误且不覆盖原文件；大于当前版本的 `schema_version` 返回 `UnsupportedConfigVersion` 且不覆盖原文件。
- 默认隐私策略：`allow_network = false`、`redact_logs = true`，并默认排除 `~/.ssh`、`~/.gnupg`、`~/.password-store`、`~/.local/share/keyrings`、`~/.config/Bitwarden`、`~/.config/KeePassXC` 及常见密码管理器应用。

## IPC 帧协议

- 传输：Unix Domain Socket（`daemon.sock`，权限 `0o600`）。
- 帧头（10 字节，大端序）：
  - `0..4`：魔数 `LTKI`
  - `4..6`：协议版本 `u16`（当前为 `1`）
  - `6..10`：载荷长度 `u32`（上限 `1 MiB`）
- 载荷：UTF-8 JSON（`RequestEnvelope` / `ResponseEnvelope`）。
- 校验：拒绝非法魔数、版本不匹配、超限载荷与超时请求。

## 模块生命周期与隔离

模块实现 `ltk_core::Module` trait，经 `ModuleRegistry` 统一管理：

- 状态机：`stopped` -> `starting` -> `running` -> `stopping` -> `stopped`；异常或超时进入 `failed`。
- 依赖校验：启动前校验依赖存在、无环且处于 `running`；停止前拒绝存在运行中依赖方的模块。
- 取消与超时：每个运行中模块持有 `CancellationToken`，启停操作均受 `timeout_ms` 限制。
- 故障脱敏：模块错误消息写入状态与日志前均经过 `redact_text`。

## 工作进程监督

`ltk_core::WorkerSupervisor` 按需启动隔离进程 `ltk-worker`：

- 默认策略：`max_restarts = 3`、`window_secs = 60`、`base_backoff_ms = 100`、`max_backoff_ms = 2000`。
- 窗口内超限后进入 `circuit_open`，拒绝自动重启直至显式 `reset_circuit`。
- 模块或守护进程退出时终止并回收子进程（`kill_on_drop(true)` + 显式 `terminate`）。

## 日志脱敏

`ltk_core::RedactingMakeWriter` 包装 `tracing_subscriber` 输出，在写入 stderr 前自动脱敏：

- `Authorization: Bearer ...` 与独立 `Bearer ...`
- `api_key` / `access_token` / `refresh_token` / `auth_token` / `client_secret` / `secret_key` / `password` / `passwd` / `pwd` / `token` / `private_key`
- 常见前缀令牌（`sk-`、`gh[pousr]_`、`hf_`）
- PEM 私钥块
