# 安全与资源基线

## 威胁模型与边界

| 威胁 | 防护措施 |
|---|---|
| 同机其他用户接入守护进程 IPC | socket 置于 `$XDG_RUNTIME_DIR/linuxtoolkit/`（`0o700`），文件权限 `0o600`；缺失 `XDG_RUNTIME_DIR` 时拒绝回退至 `/tmp` |
| IPC 协议篡改/版本错配/大帧 OOM | 校验 `LTKI` 魔数、`u16` 版本号与 `1 MiB` 载荷上限，超限与错配直接拒绝 |
| 日志泄露 API Key/令牌/私钥 | `RedactingMakeWriter` 对 stderr 输出执行统一正则脱敏 |
| 配置损坏或降级覆盖 | 原子临时文件写入（`0o600`）、迁移前 SHA-256 备份、损坏文件或未来 schema 拒绝覆盖 |
| 敏感目录/密码管理器泄露 | 默认配置排除 `~/.ssh`、`~/.gnupg`、`~/.password-store`、`~/.local/share/keyrings`、`~/.config/Bitwarden`、`~/.config/KeePassXC` 及密码管理器应用 |
| 单模块崩溃或挂死拖垮主进程 | 模块生命周期超时隔离、`failed` 状态隔离、工作进程独立进程隔离与熔断限流 |
| 未授权网络发送与提权 | `allow_network = false` 默认关闭，默认不运行高权限常驻服务，不静默修改宿主系统 |
| 内存安全漏洞 | 原生核心 crate 强制 `forbid(unsafe_code)`；Slint 生成绑定隔离在 `ltk-preview-ui` / `ltk-clipboard-ui` 并使用 `deny(unsafe_code)` |

## 权限清单

| 组件 | 所需权限 | 说明 |
|---|---|---|
| `ltk-daemon` | 用户级文件读写（XDG 目录）、Unix socket | 无 root、无网络监听、无全局输入监听 |
| `ltk-worker` | 无额外权限，按任务显式授予 | 按需拉起，关闭即退出 |
| `ltk-platform`（探测） | 用户级 D-Bus 会话总线只读查询 | 调用 `NameHasOwner` 与 Portal `Introspect` |

## 构建与运行资源预算（项目专项）

| 指标 | 稳态目标 | 预警 | 暂停新增构建 |
|---|---:|---:|---:|
| `target/` 可再生构建目录 | 10 GiB | 15 GiB | 20 GiB |
| 项目开发总占用（含 Cargo 缓存、测试数据、临时目录及构建产物） | — | — | <= 30 GiB |
| 磁盘可用预留 | `max(5 GiB, 卷容量 10%)` | — | 低于预留暂停 |

## 冻结的可复测指标项

通过 `scripts/measure_baseline.py` 采集并记录：

- `target/` 逻辑/实际磁盘占用、Cargo 全局缓存与 rustup 体积、文件系统剩余空间
- `dev` / `release` 冷热构建耗时与最终二进制体积
- `ltk-daemon` 启动耗时、空闲 RSS/PSS、空闲 CPU%、连续 IPC Ping P50/Max 延迟
- 固定合成数据集（文件数与总字节）供后续阶段回归对比

## 许可证与依赖策略

- 项目许可证：`GPL-3.0-only`（根目录提供完整 `LICENSE`，所有 crate 声明 `license.workspace = true`）。
- 依赖仅选用与 `GPL-3.0-only` 兼容的许可证（如 `MIT`、`Apache-2.0`、`BSD`、`Unlicense`、`MPL-2.0`、`GPL-3.0-only`）。
- 提交 `Cargo.lock` 保证可复现构建；二进制分发时按 GPLv3 提供对应源码与构建材料。
