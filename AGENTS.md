# LinuxToolKit 项目约定

## 磁盘空间与构建产物管理

本项目的构建与运行资源预算以 [docs/security-baseline.md](docs/security-baseline.md) 为准（单位为 GiB，`1 GiB = 1024³ B`）：

| 指标 | 稳态优化目标 | 预警 | 暂停新增构建 |
|---|---:|---:|---:|
| `target/` 可再生构建目录 | 10 GiB | 15 GiB | 20 GiB |
| 项目开发总占用（含 Cargo 缓存、测试数据、临时目录及构建产物） | — | — | <= 30 GiB |
| 磁盘可用预留 | `max(5 GiB, 卷容量 10%)` | — | 低于预留暂停 |

### 构建策略
- 统一使用根目录 Cargo Workspace 与单一 `target/` 目录，避免为子 crate 或临时验证单独复制完整构建目录。
- 日常优先 `cargo check`、针对性测试与 `cargo clippy`；阶段及最终验收执行完整测试与 `release` 构建。
- 保持 `Cargo.toml` 中已配置的 `[profile.dev]` `debug = "line-tables-only"` 与 `[profile.release]` `lto = "thin"`、`codegen-units = 1`、`strip = "symbols"`。
- 同一可写 `target/` 默认同时仅运行一个主构建任务，清理与构建互斥。

### 监控与安全清理
- 重大依赖变更、阶段结束及清理前后核查 `target/`、`ai-temp/` 与卷剩余空间（可配合 `scripts/measure_baseline.py`）。
- 达到预警阈值时先排查并列出候选（归属、大小、可重建性、活跃进程）；确认无活跃 `cargo`/`rustc` 进程后再清理过期增量缓存、临时测试二进制、无用 `ai-temp/` 下载缓存，必要时执行 `cargo clean`。
- 禁止删除源码、未提交成果、必要验收报告及文档；禁止盲目清空全局 Cargo 缓存或执行 `git clean -xfd`。
- `ai-temp/` 仅存放临时计划、报告与验证材料，并在 `.gitignore` 中忽略；测试产生的临时虚拟环境缓存与大体积构建产物在验证完成后应及时清理。
