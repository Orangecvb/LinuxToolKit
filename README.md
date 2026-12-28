# LinuxToolKit

以 Rust 为核心的 Linux 原生效率工具箱（许可证：`GPL-3.0-only`）。

- 首要目标平台：Ubuntu 24.04 GNOME Wayland（仅 Linux）。
- 架构原则：Cargo Workspace、纯 Rust 自有核心、无 Electron/WebView、按需工作进程、版本化 IPC、默认最小权限与本地优先。

## 文档索引

- [架构与接口](docs/architecture.md)
- [UI 选型与桌面能力](docs/ui-selection.md)
- [文件搜索与 MCP](docs/search-architecture.md)
- [剪贴板与文本效率](docs/clipboard-architecture.md)
- [截图与图像工具](docs/image.md)
- [翻译工作台](docs/image.md#翻译工作台)
- [GNOME 窗口与快捷键](docs/architecture.md#gnome-窗口与快捷键)
- [自动化与任务管理](docs/architecture.md#自动化与任务管理)
- [跨品牌 MTA 原生互传与桌面兼容](docs/architecture.md#跨品牌-mta-原生互传与桌面兼容)
- [安全与资源基线](docs/security-baseline.md)
- [许可证 (GPL-3.0-only)](LICENSE)

## 目录结构

| 路径 | 职责 |
|---|---|
| `crates/ltk-core` | XDG/便携路径、配置 v3 迁移（原子写 + 备份）、校验备份恢复与选择性清理、日志脱敏、单实例锁、模块注册与生命周期、工作进程监督与熔断 |
| `crates/ltk-ipc` | Unix Domain Socket 帧协议（`LTKI` magic、协议版本校验、1 MiB 限长、0600 权限） |
| `crates/ltk-platform` | 平台能力 trait、Linux/GNOME/Portal/SNI/Secret Service 探测、扩展版本对比与诚实跨桌面兼容矩阵 |
| `crates/ltk-search` | 授权目录文件索引、`inotify` 增量、模糊/全文检索、`.desktop` 启动器与本地 stdio MCP 服务 |
| `crates/ltk-clipboard` 与 `crates/ltk-clipboard-ui` | 剪贴板历史、托盘/面板入口、文本扩展、隐私排除、本地 `ChaCha20-Poly1305` 加密存储与 Wayland/X11/Portal 后端探测 |
| `crates/ltk-image` 与 `crates/ltk-preview-ui` | 按需截图、多屏合成、滚动拼接、标注、离线 OCR、翻译工作台、可选的屏幕/窗口/区域录屏、演播室裁剪/自动缩放/可选按键展示/预览与 MP4/GIF/WebP 导出、扁平化导出与可选 Slint 预览 |
| `crates/ltk-ui` | UI 壳抽象与可选 `desktop-gui`（`slint` + `ksni`）桌面后端 |
| `crates/ltk-automation` | 纯 Rust DAG 工作流引擎、可选 Lua 子集沙箱与时区感知待办系统 |
| `crates/ltk-nearby` | 跨品牌 MTA（vivo/OPPO/OnePlus/realme/Xiaomi/Honor 等）协议核心、能力探测、事务性网络回滚与有界流式传输 |
| `crates/ltk-nearby-helper` | 不断网 Wi-Fi Direct 受限 root 助手（`ltk-nearby-helper`）与需管理员认证的授权管理工具（`ltk-nearby-admin`） |
| `crates/ltk-fonts` | Fontconfig 扫描、GNOME GSettings 读写/订阅、用户字体导入/卸载、GTK CSS 字距与 Fontconfig 横向压缩（含可选 `ltk-font-settings` Slint 设置窗口） |
| `crates/ltk-worker` | 隔离按需工作进程 |
| `crates/ltk-daemon` | 守护进程与 CLI 控制入口 |
| `scripts/measure_baseline.py` | 构建空间监测（对齐 C001 10/15/20 GiB）、RSS/PSS/CPU 采样与基准数据集生成脚本 |
| `scripts/audit_sbom.py` | 生成 CycloneDX 1.5 JSON SBOM、GPL-3.0-only 兼容性与 MSRV 核验 |
| `scripts/build_deb.sh` | 构建原生 Debian（`.deb`）发布包并生成 SHA-256 校验（不静默启用桌面扩展） |

## 不安装，先试主面板

如果已经构建了同一版本的 `ltk-hub`（启用 `ltk-ui/desktop-gui`）和 `ltk-daemon`，在普通用户的图形终端执行：

```bash
bash scripts/try-hub-local.sh "$(realpath target/debug)"
```

两个程序须在同一目录；也可直接传入现有产物目录的绝对路径。脚本不编译、不安装、不接管系统服务。默认使用全新临时配置；退出后清理本次数据和进程。要保留本次试用数据可加 `--keep`。没有授权目录时，搜索不会扫描主目录。

如果只替换了经过验证且与同一版本 Hub 兼容的临时守护程序工件，可显式指定真实的绝对路径以及来自可信交付记录的预期 SHA-256（不要临时用待运行文件自身的哈希代替预期值）：

```bash
bash scripts/try-hub-local.sh "$(realpath target/debug)" \
    --daemon /absolute/path/to/ltk-daemon --daemon-sha256 "$VERIFIED_DAEMON_SHA256"
```

脚本拒绝符号链接、非规范路径或摘要不匹配的守护程序，不会覆盖现有构建物。该参数仅替换本次启动的便携守护进程及其启动探针；Hub 通过原目录调用的同版本命令行程序仍保持原样。放在 `/dev/shm` 等 tmpfs 中的临时工件通常在重启后消失，试用不等于生产安装。

剪贴板历史支持文字和 PNG 预览。“再次复制”还需要桌面提供可写的系统剪贴板：X11 后端的图片写回需要 `xclip`，纯 GNOME Wayland 缺少受支持协议时不能直接写回。安装 `xclip` **不等于**原生 Wayland 获得该能力，不能强行改会话环境变量为 X11 绕过协议限制。只有确认为 X11 会话、用户另行确认安装时，Ubuntu 上才可按需执行 `sudo apt install xclip`；试用脚本不执行该命令。试用不会自动装工具或开始监听日常剪贴板；详见[剪贴板后端说明](docs/clipboard-architecture.md#能力与后端策略)。

## 常用命令

```bash
cargo check --workspace
cargo test --workspace
cargo clippy --workspace --all-targets
cargo build --release --workspace
```

字体设置窗口可通过 `cargo run -p ltk-fonts --features desktop-gui --bin ltk-font-settings` 启动。
构建 Debian 包前请执行 `cargo build --release --workspace --offline --features ltk-fonts/desktop-gui`（如需打包或审计全部图形特性，也可同时启用 `ltk-clipboard/desktop-gui`、`ltk-image/desktop-gui`、`ltk-ui/desktop-gui`）。
默认工作区 MSRV 为 Rust 1.95；启用 `ltk-fonts/desktop-gui` 时因传递依赖 `parlance 0.1.2` 需要 Rust 1.96 或更高版本。审计依赖时也传入相应 `--features`。

### 守护进程与探测

```bash
# 探测当前桌面会话与 XDG Portal 能力
cargo run -p ltk-daemon -- probe-platform

# 启动守护进程（使用 XDG_RUNTIME_DIR/linuxtoolkit 或 --runtime-dir）
cargo run -p ltk-daemon -- run

# 控制命令
cargo run -p ltk-daemon -- ping
cargo run -p ltk-daemon -- status
cargo run -p ltk-daemon -- start-module core.health
cargo run -p ltk-daemon -- stop-module core.health
cargo run -p ltk-daemon -- clipboard-health
cargo run -p ltk-daemon -- shutdown
```

## 许可证

本项目采用 GNU General Public License v3.0（SPDX: `GPL-3.0-only`），完整文本见根目录 `LICENSE`。
