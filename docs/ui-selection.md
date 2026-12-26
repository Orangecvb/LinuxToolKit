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

## Slint 原生 Wayland 实测数据（GNOME Shell 46.0）

- 版本与特征：`slint 1.19.1`（`backend-winit-wayland`、`renderer-femtovg`、`renderer-software`、`accessibility`）。
- 必需系统开发头：`libfontconfig-dev`、`libfreetype-dev`、`libxkbcommon-dev`、`libxkbcommon-x11-dev`、`libxcb-xfixes0-dev`、`libxcb-shape0-dev`、`libxcb-randr0-dev`、`libxcb-icccm4-dev`、`libpipewire-0.3-dev`（即使设置 `RUST_FONTCONFIG_DLOPEN=1`，`fontique 0.12.0` 仍直接引用 `fontconfig_sys::Fc*`）。
- 后端协议确认：两种渲染器均加载 `libwayland-client.so.0.22.0`、`libxkbcommon.so.0.0.0`、`libfontconfig.so.1.12.1`、`libfreetype.so.6.20.1`，通过原生 Wayland 会话运行并可响应 `SIGTERM` 干净退出。

| 渲染后端 | `RSS` | `PSS` | `Private_Dirty` | 加载 GPU/EGL |
|---|---:|---:|---:|---|
| `femtovg`（默认 GPU） | `150,780 KiB` | `101,894 KiB` | `87,664 KiB` | 是（`libEGL.so.1`、`/dev/dri/renderD128`） |
| `winit-software`（纯软渲染） | `49,188 KiB` | `39,697 KiB` | `5,428 KiB` | 否 |

## 选型结论

- 主 UI 框架：**Slint**（`GPL-3.0-only` 许可完全匹配、内置多窗口与托盘语义、低空闲开销软件渲染后端可用）。
- 默认轻量面板策略：优先使用 `software` 渲染后端（`Private_Dirty` 约 `5.4 MiB`），高帧率画布/图像标注场景按需切换 `femtovg`。
- 托盘辅助：`ksni`（`Unlicense`，纯 Rust D-Bus SNI）。
- Portal 客户端：`ashpd` / `zbus`（`MIT`，纯 Rust D-Bus，无 `libdbus-1-dev` 依赖）。
- 交互实机验证：`fcitx5` 中文候选框定位、双屏 `HDMI-1 (1x)` / `eDP-1 (2x)` 跨屏缩放拖拽与两种渲染后端切换均已在真实 GNOME Shell 46.0 Wayland 会话通过验证。
- 模块接入方式：`ltk-ui` 提供可选 `desktop-gui` feature（接入 `slint 1.19` 与 `ksni 0.4`），默认不链接进 `ltk-daemon`，保持守护进程极低体积与内存占用。
