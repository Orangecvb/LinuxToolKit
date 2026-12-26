# UI 选型与桌面能力规范

## 目标环境基线

- 系统：Ubuntu 24.04.5 LTS（x86_64）
- 桌面与合成器：GNOME Shell 46.0（`ubuntu:GNOME`），原生 Wayland（`wayland-0`）
- 输入法：`fcitx5`（`GTK_IM_MODULE=fcitx`、`QT_IM_MODULE=fcitx`、`XMODIFIERS=@im=fcitx`，`kimpanel@kde.org` 已启用）
- 显示拓扑：双屏异构（`HDMI-1` 2560×1440@60 首选 1.0x；`eDP-1` 3072×1920@165 首选 2.0x）
- 托盘协议：`org.kde.StatusNotifierWatcher` 可用（`ubuntu-appindicators@ubuntu.com` 已启用）
- 凭据服务：`org.freedesktop.secrets` 可用

## XDG Desktop Portal 接口能力（GNOME 46）

| 接口 | 状态 | 说明 |
|---|---|---|
| `org.freedesktop.portal.Screenshot` | 可用 | 区域/窗口/全屏截图入口 |
| `org.freedesktop.portal.ScreenCast` | 可用 | PipeWire 录屏与共享入口 |
| `org.freedesktop.portal.Clipboard` | 可用 | Portal 剪贴板能力 |
| `org.freedesktop.portal.RemoteDesktop` | 可用 | 授权远程输入/控制 |
| `org.freedesktop.portal.InputCapture` | 可用 | 授权输入捕获 |
| `org.freedesktop.portal.Secret` | 可用 | 应用秘密存储 |
| `org.freedesktop.portal.Background` | 可用 | 后台运行授权 |
| `org.freedesktop.portal.FileChooser` | 可用 | 原生文件选择器 |
| `org.freedesktop.portal.Notification` | 可用 | 桌面通知 |
| `org.freedesktop.portal.OpenURI` | 可用 | 打开 URL/文件 |
| `org.freedesktop.portal.GlobalShortcuts` | 不可用 | GNOME Shell 46 未暴露该接口；全局快捷键需依赖桌面扩展或 X11/KDE 独立后端，不承诺绕过合成器权限 |

## 候选框架对比（Slint vs GPUI）

| 维度 | Slint (`1.19.1`) | GPUI (`0.3.0`) |
|---|---|---|
| 许可证 | `GPL-3.0-only` 或商业许可（与本项目完全一致） | `Apache-2.0`（兼容 GPL-3.0-only） |
| 渲染后端 | `software` / `femtovg` / `skia`，可按低开销调优 | Vulkan / GPU 管线为主，构建与运行占用较重 |
| Wayland / 多屏 / HiDPI | 支持 Wayland 与多窗口/每屏缩放 | 支持 Wayland/Vulkan，混合 DPI 分数缩放存在文本与弹窗对齐风险 |
| IME (`fcitx5`) | 基于标准 `winit` / Wayland text-input 协议 | 原生 Wayland 下 `fcitx5` 候选框定位易受分数缩放影响 |
| 系统托盘 | 内置 `SystemTrayIcon` API（Linux 可结合 SNI/`ksni`） | 无内置托盘，需额外接入 D-Bus SNI (`ksni`) |
| 悬浮与多窗口 | 原生多窗口与弹窗支持 | 支持多窗口与自绘浮层 |
| 开发头依赖（本机实测） | 编译桌面后端需 `libxkbcommon-dev`、`libfontconfig-dev`、`libfreetype-dev` 等 `-dev` 包 | 同上，且重依赖 GPU/Vulkan 栈 |

## 选型结论

- 主 UI 框架：**Slint**（`GPL-3.0-only` 许可完全匹配、内置多窗口与托盘语义、低空闲开销后端可选）。
- 托盘辅助：`ksni`（`Unlicense`，纯 Rust D-Bus SNI）。
- Portal 客户端：`ashpd` / `zbus`（`MIT`，纯 Rust D-Bus，无 `libdbus-1-dev` 依赖）。
- 当前编译边界：`ltk-core`、`ltk-ipc`、`ltk-platform`、`ltk-ui`（抽象层）、`ltk-worker`、`ltk-daemon` 均可在不安装额外系统 `-dev` 包的情况下构建运行；GUI 渲染端需具备 `libxkbcommon-dev`、`libfontconfig-dev`、`libfreetype-dev` 等开发头文件后启用独立 `slint` 后端验证真实窗口、IME 与多屏表现。
