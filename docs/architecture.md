# 架构与接口规范

## 工作区约束

- `unsafe_code = "forbid"`、`missing_docs = "warn"`、`clippy::unwrap_used = "warn"`、`clippy::expect_used = "warn"`。
- 统一许可证 `GPL-3.0-only`（全部解析依赖均兼容且无禁用依赖；默认构建 317 包，启用 `ltk-fonts/desktop-gui` 为 585 包）。
- 无 Electron/WebView、无 Windows 目标代码、默认不请求提权或常驻高权限服务。
- `dev` profile 默认 `debug = "line-tables-only"`；`release` profile 使用 `lto = "thin"`、`codegen-units = 1`、`strip = "symbols"`。

## 运行时目录（XDG）

由 `ltk_core::AppPaths` 解析，支持 `LTK_CONFIG_DIR` / `LTK_DATA_DIR` / `LTK_CACHE_DIR` / `LTK_STATE_DIR` / `LTK_RUNTIME_DIR` 绝对路径覆盖。缺失 `XDG_RUNTIME_DIR` 时拒绝回退至共享 `/tmp`。所有受管目录为 `0o700`，配置文件、索引文件、锁文件与 IPC socket 为 `0o600`。

## 原子安全写入（`ltk_core::safe_fs::write_atomic_private`）

- 使用 `getrandom` 生成 128-bit 随机后缀临时文件名，通过 `OpenOptions::create_new(true).mode(0o600)` 独占创建（无 umask 暴露窗口、无同进程/跨进程碰撞）。
- 执行文件 `sync_all` -> `rename` -> 父目录 `sync_all`；任一步失败立即清理临时文件。
- 复用于 `ConfigStore`（配置与迁移备份）、`FileIndex`、`CommandStore` 与 `BookmarkStore`。

## 配置格式与迁移

- 文件：`$XDG_CONFIG_HOME/linuxtoolkit/config.toml`（当前 `schema_version = 3`），支持 `--portable <abs_dir>` / `LTK_PORTABLE_DIR` 隔离便携模式。
- 含 `[general]`、`[privacy]`、`[search]`（`authorized_roots`、`enable_fulltext`）、`[clipboard]`、`[tray]`（默认 `sync_enabled = false`）、`[nearby]`（默认 `enabled = false`、`visible = false`、`auto_accept = false`、`allow_single_nic_disconnect = false`、`allow_legacy_compat_mode = false`）、`[fonts]`（默认 `enabled = false`、`width_percent = 100`、`letter_spacing_tenths_px = 0`）、`[shortcuts]`（语法校验与冲突检测）及 `[modules.*]`。
- 读取采用 `O_NOFOLLOW` + `O_NONBLOCK` + post-open `fstat` 与上限读取。旧版（v1/v2）先生成带 SHA-256 短哈希的 `config.v{1,2}.<hash>.bak.toml` 备份，再无损迁移写入 v3；损坏、符号链接或未来版本拒绝覆盖原文件。
- 统一备份/恢复与卸载清理通过 `ltk-daemon settings` 暴露：`show`、`compat`、`module`、`shortcut`、`set-general`、`backup`、`restore --conflict {skip|overwrite|keep_both|fail}`、`delete-data --mode {keep_all|delete_cache|delete_data_keep_config|delete_all} [--confirm]`、`tray-export`、`tray-import`（复用 `desktop::Settings` 完整校验并备份旧文件）以及 `fonts ...`（系统字体管理，见下节）。备份恢复强制白名单相对路径、逐级非符号链接校验与失败回滚。

## 系统字体管理（`ltk-fonts` / `fonts.manager`）

`ltk-fonts` 为纯 Rust 核心，依赖系统已有的 Fontconfig（`fc-list`/`fc-cache`）与 GNOME GSettings（`gsettings`），无需安装 GNOME Tweaks。模块由 `[fonts] enabled` / `settings module fonts.manager --enabled` 控制；读操作（扫描、预览、状态、watch）始终可用，写操作必须显式启用且只由用户命令触发，后台不写入。

通过应用列表或 LinuxToolKit GNOME 托盘菜单的「字体设置…」打开 Slint 窗口。窗口按需运行，提供四种系统字体、字号、缩放、抗锯齿、微调和中英文预览。字号栏显示当前描述使用的 pt 或 px；只改字号会保留原有家族、字重、斜体、伸缩样式和变量轴设置。应用前会检查正在修改的 GNOME 值是否已被其他应用更改。窗口订阅界面字体和窗口标题字体的 GSettings 变更，监听不可用时回退到定时读取。窗口内可以放弃未应用的草稿，或撤销最近一次系统字体应用。撤销仅恢复该次应用改过、且仍匹配写入值的设置，保留其他修改。字距和字宽可以先预览，再单独保存或恢复默认。导入支持本地路径，也可使用 Zenity 文件选择器。卸载仅针对 LinuxToolKit 的导入清单并要求二次确认。系统字体选择保留 Fontconfig 字面提供的宽度样式。Slint 预览按字族、字重和斜体匹配；TTC/OTC 列表中的面索引供识别，同样式字面由系统匹配。

```bash
ltk-daemon settings module fonts.manager --enabled true
ltk-daemon settings fonts capabilities
ltk-daemon settings fonts list [--query 雅黑] [--families] [--limit 50]
ltk-daemon settings fonts show
ltk-daemon settings fonts apply --slot interface --family "Noto Sans CJK SC" --size 11 [--weight Medium] [--slant Italic]
ltk-daemon settings fonts apply --text-scale-percent 110 --antialiasing grayscale --hinting slight --rgba-order rgba
ltk-daemon settings fonts preview [--family "Microsoft YaHei"] [--size 12] [--text "..."]
ltk-daemon settings fonts watch [--interval-ms 1000] [--max-events 0]   # 只读轮询，外部修改（GNOME Tweaks）输出 changed 事件
ltk-daemon settings fonts import /path/to/font.ttf                       # 复制到 $XDG_DATA_HOME/fonts/linuxtoolkit
ltk-daemon settings fonts imported
ltk-daemon settings fonts remove font.ttf | <sha256-prefix>
ltk-daemon settings fonts letter-spacing --px 0.5 | --clear
ltk-daemon settings fonts width --percent 90                             # 100 清除
ltk-daemon settings fonts advanced-status
ltk-daemon settings fonts reset-advanced
```

- **字体目录扫描**：`fc-list` 输出解析 `file/index/family/style/weight/width/slant/spacing/lang`，保留 TTC/OTC 每个 face 的 index 与英文/本地化家族别名，搜索覆盖中文与英文名称、样式和文件路径。
- **GNOME 选择**：读写 `org.gnome.desktop.interface` 的 `font-name`、`document-font-name`、`monospace-font-name`、`text-scaling-factor`、`font-antialiasing`、`font-hinting`、`font-rgba-order` 与 `org.gnome.desktop.wm.preferences titlebar-font`；整批校验通过后才逐键写入并回读核对（写入/校验失败会回滚已写键），`fc-list` 扫描失败或未知字体家族会被拒绝；不修改 `org.gnome.desktop.wm.preferences` 以外与字体无关的键。
- **字体导入**：仅接受普通文件（拒绝符号链接）、`.ttf/.otf/.ttc/.otc`、单文件 `<= 64 MiB`；SHA-256 重复检测；原子复制后登记 `$XDG_DATA_HOME/fonts/linuxtoolkit/.linuxtoolkit-fonts.json`（`0o600`）并仅对该目录执行 `fc-cache -f`；`remove` 只删除清单中记录且在删除前复验 SHA-256/大小仍一致的文件，拒绝外来文件、内容已被替换的同名文件与系统字体；导入/删除通过清单锁串行化并校验 sfnt/TTC 魔数与表目录，拒绝伪造/损坏字体。仓库和安装包不包含任何字体文件（不分发微软雅黑等未授权字体）。
- **GTK 字间距**：在 `$XDG_CONFIG_HOME/gtk-3.0/gtk.css` 和 `gtk-4.0/gtk.css` 写入托管块。GTK3 使用 `textview text`，GTK4 使用 `textview`，两种规则均针对 `GtkTextView`。Ubuntu 24.04 的 GTK 4.14.5 中，0／2／4 px 的字距使英文样本宽度由 220 增至 264／308 px，中文由 200 增至 218／236 px。同一窗口内的标签宽度保持不变。旧版 GTK4 托管块在下一次明确保存时更新。首次修改保存原始 CSS，更新前核对文件指纹，清除时只移除托管块。
- **Fontconfig 横向压缩**：在 `$XDG_CONFIG_HOME/fontconfig/conf.d/50-linuxtoolkit-width.conf` 写入带标记的 `<match target="font"><edit name="matrix">` X 轴缩放（50%–100%，默认 100% 即删除托管文件）。已在 Ubuntu 24.04 GTK3/Pango 实测：85% 时英文宽度 159→135 px、中文 170→140 px，高度保持 20/25 px；90% 时 159→145、170→150，高度不变。不使用 `font-stretch` 或仅 `fc-match` 矩阵存在性冒充效果；运行中的应用需重启才加载新 Fontconfig 配置；本模块不修改终端/等宽的字体选择默认值，但 Fontconfig `matrix` 是全局的，会同样作用于匹配到的等宽字体（已在能力矩阵、配置说明与命令输出中注明）；修改前保留首次原始配置备份并在写入前检测并发修改。
- **便携与隔离**：`--portable <abs_dir>` / `LTK_PORTABLE_DIR` 下桌面 GSettings 仅供读取，CLI 与图形页均拒绝系统字体写入。导入字体使用便携数据目录的 `fonts/linuxtoolkit`，GTK/Fontconfig 托管配置使用便携数据目录的 `font-xdg-config`。`XDG_*`/`HOME` 必须是规范化的绝对路径，拒绝相对路径与 `..`。
- **兼容矩阵**：`settings fonts capabilities` 如实区分 GNOME Shell、GTK3、GTK4、Qt、Electron/Chromium、Arke、KDE/X11 的家族/字间距/宽度能力；未安装或未实测项标记为 untested/unverified，不宣称全平台一致。

## IPC 帧协议与服务端保护

- 传输：Unix Domain Socket（`daemon.sock`，权限 `0o600`）。
- 帧头（10 字节大端）：`LTKI` 魔数 + `u16` 版本（`1`）+ `u32` 载荷长度（上限 `1 MiB`）。
- 载荷：UTF-8 JSON（支持 `Ping`、`GetStatus`、`StartModule`、`StopModule`、`SearchFiles`、`TriggerRescan`、`GetSearchHealth`、`ClipboardCall`、`GetClipboardHealth`、`SpawnWorker`、`StopWorker`、`Shutdown`）。
- 服务端保护：并发连接上限 `64`（`Semaphore`）、单帧读超时 `5 s`、单帧写超时 `5 s`、非法魔数/版本错配/超限载荷直接拒绝。

## 守护进程内置模块

- `core.health`：实时健康遥测模块，统计运行时间与已服务 IPC 请求数。
- `search.index`（依赖 `core.health`）：接入真实 `ltk_search::LiveSearchService`（紧凑元数据索引 + 持久化 Tantivy 全文索引 + `inotify` 后台合并监听），停止模块即销毁监听线程并落盘。
- `clipboard.manager`（依赖 `core.health`）：剪贴板历史、文本扩展与 `ChaCha20-Poly1305` 本地加密存储，停止模块即取消清理任务并释放写锁。
- `nearby.mta`（依赖 `core.health`）：跨品牌 MTA 原生互传核心与能力状态。
- `fonts.manager`：系统字体管理配置与受控写权限开关（不运行后台写入器）。

## 单实例与工作进程监督

- `SingleInstanceLock` 基于 `flock(2)`，`Drop` 时显式执行 `flock(Unlock)` 防止并发 `fork` 窗口残留锁。
- `WorkerSupervisor` 按需拉起 `ltk-worker`，默认 `max_restarts = 3` / `window_secs = 60` 指数退避与熔断。

## GNOME 窗口与快捷键

GNOME Shell 46 Wayland 的窗口操作需要可选的 [LinuxToolKit Desktop Bridge](../desktop/gnome/linuxtoolkit@linuxtoolkit.local/)（`.deb` 安装包暂存于 `/usr/share/linuxtoolkit/gnome-extension/linuxtoolkit@linuxtoolkit.local`，不静默启用）。将扩展目录复制到当前用户的 `${XDG_DATA_HOME:-$HOME/.local/share}/gnome-shell/extensions/`，保留目录名 `linuxtoolkit@linuxtoolkit.local`。首次安装后注销并重新登录，然后在 GNOME 扩展管理器中启用。停用扩展会立即解除 LinuxToolKit 注册的快捷键并关闭桥接接口。卸载前先停用，再在扩展管理器中移除用户扩展。

```bash
ltk-daemon window status
ltk-daemon window apply tile top-left
ltk-daemon window apply move 2
ltk-daemon window apply switch 2
ltk-daemon window bind '<Super><Shift>F11' tile left
ltk-daemon window unbind '<Super><Shift>F11'
```

工作区使用从 1 开始的当前编号。分区支持左右、上下、四角和整个工作区域，按焦点窗口所在显示器扣除面板后的工作区域计算。应用的窗口尺寸限制仍由合成器处理。快捷键由用户显式注册，在当前扩展会话生效；组合键不可用时返回冲突错误。锁定屏幕时拒绝调用，活动概览中暂停窗口操作。KDE 和 X11 需要各自的后端。

Rust CLI 通过会话 D-Bus 查询 `org.gnome.Shell` 的当前拥有者，再向该连接上的 `org.linuxtoolkit.Window1` 发送有超时的请求。扩展仅处理预定义的窗口动作、工作区切换和快捷键，不枚举窗口标题，也无需运行 LinuxToolKit 守护进程。

## 系统托盘与附近互传入口

`ltk-daemon tray list` 从当前会话已有的 StatusNotifier watcher 读取宿主状态和注册项，并将每项解析到当前 D-Bus 所有者和对象路径。输出为 JSON。不同注册名指向同一个所有者和对象路径时只保留一项，已退出、格式错误和超出限额的注册项计入 `skipped`。命令无需启用 GNOME 桥接扩展，无需注册额外 watcher 或宿主。

`ltk-daemon tray inspect <registration>` 查询单项属性，`tray menu <registration>` 读取有大小、深度和节点上限的 DBusMenu，`tray invoke <registration> <action>` 调用该项公开的激活、次级激活、上下文菜单或滚轮动作。注册名取自 `tray list`。应用退出或不提供对应能力时，命令返回明确错误。

启用 GNOME 扩展后运行 `ltk-daemon desktop run` 打开可选的桌面服务；`ltk-daemon desktop install-service` 会写入 `~/.config/systemd/user/ltk-desktop.service`（`ExecStart=<当前 ltk-daemon> desktop run`，`WantedBy=graphical-session.target`、`Restart=on-failure`）并 `systemctl --user daemon-reload && enable --now`，登录后自动常驻、日志进 user journal；`ltk-daemon desktop uninstall-service` 停用并删除该单元（仅删除带 `Managed by ltk-daemon desktop install-service` 标记的文件）。桥接复用 Ubuntu AppIndicator 的现有图标、菜单和动作；附加 `--bounded-tray` 可改由扩展内的有界渲染器显示图标与菜单（单图标 ≤ 20 KiB PNG / 64×64、菜单有深度与节点上限，异常或超时时回退，需当前扩展支持）。在图标上按住 Shift 拖动可调整顶栏顺序、移入折叠区或从折叠区拖回顶栏。“Manage tray icons”提供键盘排序、移动、隐藏和恢复。拖拽目标显示插入提示，按 Esc 可取消。无法稳定区分的同应用实例共享一条布局规则。服务退出或扩展停用后，图标交还原宿主。

在没有 StatusNotifier watcher 的会话中，`ltk-daemon tray serve-watcher` 可为外部 SNI 图标和宿主提供注册服务。它校验注册方的 D-Bus 名称所有权，在名称丢失时移除条目，遇到已有 watcher 即退出。`ltk-daemon tray watch` 以 JSON Lines 输出当前 watcher 的注册与宿主变化。

布局保存到 `$XDG_CONFIG_HOME/linuxtoolkit/desktop.json`。该文件支持图标大小 `icon_size`、左右间距 `spacing`、折叠区列数 `columns` 和逐项 `alias`、主题图标名 `icon`、符号图标颜色 `color`（`#RRGGBB`）。逐项 `actions` 可为 `click`、`double_click`、`long_press`、`middle_click`、`scroll` 配置 `activate`、`secondary_activate`、`menu`、`context_menu` 或 `ignore`。省略 `actions` 时使用原宿主的点击和滚动行为。使用 `ltk-daemon desktop config` 查看当前配置与默认值。在服务停止时编辑配置，重启后应用。

托盘中的 “Nearby sharing” 显示原生互传可用性与可见性，提供设备、确认请求和传输状态入口。未连接互传后端时，相关操作显示为不可用。

## GNOME 手势与输入映射

`ltk-daemon desktop run --enable-input` 在当前会话启用 `desktop.json` 中明确配置的规则。默认关闭。每条规则可使用 GNOME 应用 ID 限定作用范围，例如 `org.gnome.TextEditor.desktop`。同一事件优先匹配当前应用的规则，再匹配全局规则。

```json
{
  "schema_version": 1,
  "rules": [
    {"application": "org.gnome.TextEditor.desktop",
     "trigger": {"kind": "swipe", "fingers": 4, "direction": "left"},
     "action": "tile_left"},
    {"trigger": {"kind": "shortcut", "accelerator": "<Super><Shift>F9"},
     "action": "next_workspace"},
    {"trigger": {"kind": "button", "button": 8},
     "action": "middle_click"}
  ]
}
```

动作包括 `tile_left`、`tile_right`、`previous_workspace`、`next_workspace`、`primary_click`、`middle_click` 和 `media_play_pause`。滑动方向使用触控板的实际移动方向。Shell 只处理已配置的事件，输入权限基于当前 GNOME 会话，映射无需读取 evdev 或提权。锁屏、活动概览或焦点窗口改变时丢弃未执行动作。合成鼠标点击只在光标位置保持不变且仍指向焦点窗口时发送。映射输入的额外鼠标键与注入输出的按键范围独立，防止输出再次触发同一映射。

按 `Super+Shift+F12`、从托盘选择 “Stop input mappings” 或运行 `ltk-daemon desktop stop-input` 可立即停用输入映射。应急快捷键不可用时，输入映射保持关闭。GNOME 已占用的快捷键会报冲突。停止桌面服务或停用扩展会解除快捷键并释放虚拟输入设备。

## 自动化与任务管理

`ltk-automation`（Cargo 特性 `lua` 默认启用，可单独关闭）提供纯 Rust、零 `unsafe`、无新增外部依赖的本地工作流引擎与待办系统，经 `ltk-daemon` 子命令暴露：

```bash
ltk-daemon automation list|save|show|delete|preview|run|resume|runs|run-show
ltk-daemon automation lua-eval 'return 1 + 2'
ltk-daemon todo add "核对配置" --priority high --due 2026-12-28T09:00:00+08:00 --repeat monthly:1:28
ltk-daemon todo search --text 核对 --min-priority high
ltk-daemon todo export todos.json
ltk-daemon todo import todos.json --conflict keep_both
ltk-daemon todo plan "- 紧急修复构建\n- 编写测试并归档"
```

- 工作流为版本化 DAG JSON（`$XDG_DATA_HOME/linuxtoolkit/automation/workflows/*.json`，`0o600` 原子写入），支持手动、间隔、定时、文件、剪贴板模式及待办事件触发器、模板变量 `{{var}}`、条件分支、超时、协作取消与重试；每次运行生成脱敏日志 `$XDG_STATE_HOME/linuxtoolkit/automation/runs/<run_id>.json`，`resume` 跳过已完成节点。
- 权限预览在执行前计算风险等级与缺失授权。网络、文件写入、命令执行均默认拒绝，须同时显式授权白名单与 `--confirm-dangerous`；文件写入拒绝 `..`、符号链接与敏感排除目录（如 `~/.ssh`），命令执行直传 argv 不经 shell；P7 离线运行器禁止直接发起原始网络请求。
- 可选纯 Rust Lua 子集沙箱移除 `os`、`io`、`package`、`debug`、`require`、`load`/`loadstring`、`dofile`、`getmetatable`/`setmetatable`、`_G` 等逃逸面，并强制步数、调用深度、字符串长度、表项数、内存估算及超时/取消上限；`ctx.log` 自动脱敏。
- 待办数据保存于 `$XDG_DATA_HOME/linuxtoolkit/automation/todos.json`（`0o600`），保留 RFC 3339 显式时区偏移；重复规则支持日/周/月（月末夹紧）/年并保持提醒提前量；导入支持 `skip`/`overwrite`/`keep_both`/`keep_newer`/`fail` 冲突策略；离线规划仅输出草案供人工确认，不联网、不自动写入或执行外部操作。

## 跨品牌 MTA 原生互传与桌面兼容

`ltk-nearby`（模块 ID：`nearby.mta`，`GPL-3.0-only` 纯 Rust 独立实现，不引用或链接 `cattysend`/MITNC-1.1 源码）提供多品牌互传联盟（MTA）协议核心与 Linux 能力探测：

- **多品牌支持**：内置 `vivo` / `iQOO`（OriginOS）、`OPPO` / `OnePlus` / `realme`（ColorOS / OxygenOS / realme UI）、`Xiaomi` / `Redmi` / `POCO`（HyperOS / MIUI）、`Honor`（MagicOS）、`Meizu`（Flyme）、`Lenovo` 及通用 `generic_mta` 配置；识别 MTA v1（`0x3331` / `0x9955`）与 v2（`0x3333` / `0x3334`）UUID。`LocalSend`、`Quick Share`、`AirDrop` 仅保留未实现适配器占位，不替代 MTA。
- **状态机与安全模型**：Sans-I/O 状态机严格约束阶段顺序、单调序号与有界 FIFO 防重放窗口，拒绝未经版本协商的请求、降级与非法文件名；默认拒绝未校验身份的遗留对端，可信自动接收要求已校验的 SHA-256 指纹与全局/逐设备双重开关；PSKs 与传输密钥使用 `zeroize`，日志/历史/探测报告脱敏 MAC 与完整目录路径。
- **传输与网络回滚**：有界流式接收强制 `O_NOFOLLOW`、非符号链接目录、`0o600` 无覆盖原子发布（重名自动加 `(n)`）、ZIP 膨胀率与配额限制、取消清理及 SHA-256 校验。Wi-Fi Direct 事务日志持久化于 `$XDG_STATE_HOME/linuxtoolkit/nearby/network_journal.json`（`0o600`，不存明文 PSK），单网卡并发未确认时拒绝断网；回滚仅按严格校验的 UUID 删除本会话创建资源，幂等处理已删资源。
- **Linux 发送热点**：`ltk-daemon nearby send` 默认使用 2.4 GHz 信道 6。可通过 `--hotspot-band 5` 选择 5 GHz 信道 36（5180 MHz），取决于网卡、当地信道规则与接收设备支持。需要回退时重新执行并指定 `--hotspot-band 2.4`。MTA 握手与 NetworkManager 使用同一频段和信道。
- **不断网发送（Wi-Fi Direct GO）**：`ltk-daemon nearby send --keep-network` 通过 `pkexec` 启动 `/usr/bin/ltk-nearby-helper keep-network`（受限 root 助手，只接受固定参数：2.4 GHz 频率、192.168.49.1/24、固定 DHCP 范围）。助手先校验自身为 root 所有且普通用户不可改的可信安装路径，再在 `/run/ltk-nearby-helper/` 下获取跨进程独占锁，读取/恢复上一次中断事务（只清理日志中证明属于 LinuxToolKit 的资源，无法证实时报告冲突而不按名称删除），随后将本次事务（boot id、pid/启动时间、调用者 UID、接口与 ifindex、DHCP 进程、策略状态）持久化到 `/run/ltk-nearby-helper/state.json`。它临时原子写入 `/etc/dbus-1/system.d/zz-ltk-nearby-keepnet.conf`（仅拒绝 `fi.w1.wpa_supplicant1` 的 `RemoveInterface`，带 LinuxToolKit 标记）并 `systemctl reload dbus`，经 root 所有的 `/run/wpa_supplicant/p2p-dev-*` 控制 socket 发 `P2P_GROUP_ADD`，只对本次新建组的 ifindex 记录并配置地址、启动 `dnsmasq`，向 stdout 输出一行组凭据 JSON 后等待 stdin EOF/信号；退出时以可重试流程停 dnsmasq、`P2P_GROUP_REMOVE`、删除该 drop-in 并重载 dbus，确认全部恢复后才清除事务日志并报告成功。系统单元 `ltk-nearby-recover.service` 与 `ltk-nearby-helper recover` 在启动时清理遗留会话，卸载时 `ltk-nearby-admin remove-polkit-rule` 与 `recover` 清理规则和临时资源。授权方式由 `[nearby] keep_network_auth`（默认 `prompt`）与 `ltk-daemon nearby keep-network-auth <prompt|remember>` 控制：`prompt` 每次经 polkit 对话框输入管理员密码；`remember` 运行独立的 `/usr/bin/ltk-nearby-admin install-polkit-rule`（该二进制不受免密规则覆盖，管理操作始终需要管理员认证），仅写入当前请求用户（`PKEXEC_UID`/`SUDO_UID` 对应账户）、本地活动会话的每用户文件 `/etc/polkit-1/rules.d/50-linuxtoolkit-nearby-helper-<user>.rules`，只放行 `/usr/bin/ltk-nearby-helper`；不信任 `target/`、HOME 或临时目录路径，不按 `sudo` 组授权。`ltk-nearby-admin` 与启动助手自身均校验 `/proc/self/exe` 必须为 root 所有、组/其他不可写、无符号链接的 `/usr/bin` 安装路径，用户可写构建路径无法经 `pkexec` 提权执行。用户可随时用 `prompt` 或 `ltk-nearby-admin remove-polkit-rule` 撤销。仓库模板见 `desktop/polkit/50-linuxtoolkit-nearby-helper.rules`（仅作参考，不随包启用）。升级迁移：`ltk-nearby-helper recover`（开机与每 30 秒由 `ltk-nearby-recover.service`/`.timer` 执行，也在卸载时调用）会删除旧版共享规则（无论是否带标记，只要匹配旧模板或按 `sudo` 组/内嵌用户可写路径放行）；独立的 timer 可在助手被 SIGKILL 后 30 秒内清理遗留 D-Bus 策略与组接口并把冲突写入日志；配置中的 `keep_network_auth = "remember"` 保留，下次发送时仅提示一次管理员重新授权并原子写入当前用户规则（用户状态目录标记 `nearby/polkit_rule_v2`），之后恢复免密发送；若系统/管理员规则已被外部删除，也会在下次发送时重建一次。
- **控制平面与右键入口**：`ltk-daemon nearby {status,probe,vendors,scan,advertise,send,receive,enable,disable,visible,keep-network-auth,trust-list,trust-revoke,history,clear-history,recover,install-nautilus-script,uninstall-nautilus-script}`。`advertise` 通过 BlueZ `LEAdvertisingManager1`（`0x3331` / `0x01ff` / `0xffff` UTF-8 设备名）与 `GattManager1`（`0x9955` / `0x9954` / `0x9953`）发布可发现状态，并在接收 `CHAR_P2P` 载荷后立即脱敏与 `zeroize`；`scan` 解码 `0xffff` 名称并屏蔽 BlueZ MAC 格式 `Alias`。Nautilus 右键采用可选、可逆的用户级 `~/.local/share/nautilus/scripts/`；`desktop.rs::nearby_command` 校验 `org.gnome.Shell` 调用方，默认关闭。
- **GNOME 文件管理器发送**：使用 `nearby install-nautilus-script` 注册可选的 Nautilus 脚本，并运行 `desktop run`。从文件右键菜单选择该脚本只会暂存本地普通文件。顶栏「Nearby sharing」可以扫描设备、确认收件手机与文件后发送，并查看进度、取消或重试。桌面发送要求 `[nearby]` 已启用，同时允许 `allow_single_nic_disconnect` 和 `allow_legacy_compat_mode`，并在每次发送前确认临时离网与原生兼容风险。设置 `[nearby] desktop_keep_network = true` 时桌面发送改走独立 Wi-Fi Direct 组（`send_files_keep_network`，保留当前 Wi-Fi；确认对话框改为提示可能弹出管理员授权），此时不再要求 `allow_single_nic_disconnect`；`NearbyStatus` 快照新增 `keep_network` 字段供托盘调整文案与阶段提示。暂存和设备缓存只存在于桌面服务内存中。接收仍由 `nearby receive` 提供。
- **兼容矩阵与当前边界**：`ltk-daemon settings compat` 如实标记 GNOME Wayland、KDE Wayland 与 X11 能力，并对比捆绑与已安装扩展版本、记录 `ubuntu-appindicators` 共存状态；保持按桌面与设备区分实测支持。

## 日志脱敏

`RedactingMakeWriter` 在写入 stderr 前对 Bearer 令牌、`api_key`/`password`/`token`/`secret`/`private_key`、常见前缀密钥与 PEM 私钥块统一脱敏。
