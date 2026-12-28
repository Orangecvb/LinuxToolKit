# 截图与图像工具

`ltk-image` 是独立的按需进程，退出后不保留后台监听或项目历史。默认构建需要 Rust 1.95 或更新版本（启用 `ltk-fonts/desktop-gui` 的完整图形工作区构建因传递依赖需要 Rust 1.96 或更新版本）。默认构建提供命令行功能，预览需要启用桌面特性。

```bash
cargo build --locked -p ltk-image --features desktop-gui
target/debug/ltk-image probe
target/debug/ltk-image capture --accept-portal-file -o selection.png
target/debug/ltk-image preview selection.png
```

## 桌面授权和隐私

截图使用交互式 XDG Desktop Portal。可选的区域、窗口、全屏及跨屏缩放由当前桌面提供。坐标以返回图像左上角为原点，单位是实际像素。选择器等待上限为 120 秒，可在系统对话框取消或按 Ctrl+C。取消与拒绝均以失败退出，部分桌面返回相同错误码。

系统服务可能独立保存未标注的原图，因此必须显式传入 `--accept-portal-file`。工具不删除系统或用户文件，不能识别密码管理器和敏感窗口。请先隐藏敏感内容。命令行参数可能出现在进程列表和 shell 历史中，文字标注请勿包含秘密。

## GNOME 多屏

```bash
target/debug/ltk-image layout
target/debug/ltk-image choose-desktop -o chosen.png
target/debug/ltk-image capture --all-screens --accept-portal-file -o desktop.png
target/debug/ltk-image desktop left.png right.png --crop 2460,240,200,200 -o seam.png
```

`layout` 只读查询 Mutter 的当前布局，按屏幕左边缘、上边缘排序。`capture --all-screens` 按此顺序逐次请求系统选择器，请每次选择对应显示器的全屏。各屏拍摄时间不同。取消其中一次会使整个操作失败，系统服务可能仍保留先前的单屏原图。若已有各屏的截图，按同一顺序交给 `desktop` 即可。

如果 GNOME 已保存截图，但 Portal 返回代码 2，工具无法区分取消、拒绝和其他失败，会停止处理。使用 `choose-desktop` 可以按屏幕顺序从系统文件选择器逐张选择已经保存的本地截图。工具不扫描截图目录，也不会在失败后自动读取其他文件。

输出使用当前布局的坐标系。物理布局保留原生像素，逻辑布局按屏幕缩放比例调整原生截图的大小。屏幕间空隙填黑。拒绝尺寸不符、重叠和镜像布局。相同尺寸的屏幕无法仅凭像素尺寸识别，请核对输入顺序。工具不修改显示设置。

## 拼接、标注和导出

```bash
target/debug/ltk-image edit top.png bottom.png --crop 12,60,662,438 -o long.png
target/debug/ltk-image edit selection.png -o annotated.png \
  --op mask,10,10,180,40 --op mosaic,20,80,100,32 \
  --op arrow,250,90,150,50 --op text,40,130,Example \
  --font /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf
```

`--crop x,y,宽,高` 在标注前裁剪。多屏模式对合成后的桌面裁剪，滚动模式对每帧应用相同的矩形。标注坐标相对于裁剪和拼接后的图像。

按从上到下的顺序提供 1 至 32 张同宽图片。滚动时保持相同缩放和裁剪，排除固定栏、滚动条和动画。相邻帧须有至少 8 行逐像素相同的重叠。多解、短周期重复和整帧重复会被拒绝。请预览结果确认拼接位置。

`--op` 可重复最多 128 次。遮盖和马赛克参数为左上角 x、y、宽、高。箭头参数为起点和终点坐标。文字参数为左上角 x、y 和标签，需指定可信的本机字体。`--op undo` 撤销前一项操作。涉及隐私请用 `mask` 完全覆盖，马赛克仍可能泄露信息。工具不会自动定位敏感区域。

输入支持 PNG 和 JPEG，每份最多 32 MiB，单边不超过 32768 像素，总像素不超过 33554432，拼接结果也受尺寸限制。导出重新编码为不含图层和源元数据的 RGB PNG，透明像素合成到白底。输出目录须已存在，文件私有且拒绝覆盖。仅在编辑完成后发布目标文件。

## 录屏与导出

`recording` 需要启用 Cargo 的同名特性。Ubuntu 24.04 构建使用 `libgstreamer1.0-dev` 和 `pkg-config`。运行需要 XDG ScreenCast Portal、PipeWire 和 GStreamer 的 `gstreamer1.0-pipewire`、`gstreamer1.0-plugins-base`、`gstreamer1.0-plugins-good`。MP4、GIF 和 WebP 导出使用系统 FFmpeg。

```bash
cargo build --locked -p ltk-image --features recording
target/debug/ltk-image recording probe
target/debug/ltk-image recording record --source screen --seconds 10 -o screen.mp4
target/debug/ltk-image recording record --source window --region 0,0,640,360 -o crop.mkv
target/debug/ltk-image recording record --source window --audio -o window.mkv
target/debug/ltk-image recording export crop.mkv -o crop.webp
```

每次录制从系统对话框选择一块屏幕或一个窗口。区域使用选中源的像素坐标，从左上角起算，裁剪在编码写盘前完成。窗口画布的尺寸和留白由合成器决定。像素尺寸超出支持范围、区域越界或协商分辨率在录制中改变时，录制会停止。光标默认隐藏，使用 `--cursor` 可加入画面。音频默认关闭，`--audio` 使用默认音频输入，`--audio=源名称` 可指定输入或回放监听源，可用 `pactl list short sources` 查询。GIF 和 WebP 只导出画面。

按 Ctrl+C 正常结束并保存。保存路径须位于已存在的目录，输出权限为 `0600`，已有路径会被拒绝。如果磁盘可用空间低于 256 MiB，录制或导出会停止。录制或导出失败时，已写入的录制数据保留在目标目录下私有的 `.ltk-recording-*/recording.mkv`。进程被强制终止时，可在同一位置查找原始录制，进程退出后用 `recording export` 尝试恢复到新文件。恢复范围取决于中断前已写入的帧。

## 演播室

`recording studio` 对本地 Matroska 录制做后期处理：裁剪、按比例自动缩放、可选的按键展示叠加、单帧预览与导出。源录制只读，结果写入新文件。

```bash
target/debug/ltk-image recording studio window.mkv --height 720 --crop 40,20,1280,720 -o edited.mp4
target/debug/ltk-image recording studio window.mkv --width 640 --preview frame.png --at 1.5
target/debug/ltk-image recording studio window.mkv --keys keys.jsonl --preview frame.png --at 2.0 -o edited.webp
```

- `--crop x,y,宽,高` 先裁剪；`--height` 或 `--width` 指定一边（须为偶数）后，另一边按宽高比自动计算并取偶数，例如 640×360 指定 `--height 100` 得到 150×100。输出每边 2–8192 像素且总像素不超过 16M。
- `--preview` 与 `--at 秒` 用与导出一致的滤镜链渲染单帧 PNG，至少指定 `--output` 或 `--preview` 之一。
- 按键展示默认关闭，录屏与演播室都不采集键盘。启用时用 `--keys` 提供本地 JSONL 轨道，每行 `{"t":秒,"label":"Ctrl+C","duration":秒,"sensitive":false}`；`duration` 省略为 1 秒（允许 0.05–10），`label` 限 1–24 个 ASCII 字母、数字、空格或 `+ - _ = / .`，`--font` 指向受信任的本地字体。`"sensitive": true` 的事件被跳过且不参与叠加。
- 导出格式同录制：MP4 与带滤镜的 MKV 将视频重编码为 H.264 并保留音频，无滤镜的 MKV 直接重封装，GIF 和 WebP 只含画面。H.264 输出会把奇数边长补齐为偶数；GIF 与 WebP 按 15 fps 导出，编码器可能合并相同的帧，时长不变。输出 0600 且拒绝覆盖已有路径。
- 导出前后校验源录制的 SHA-256，不一致时失败且不发布。`.ltk-recording-*` 私有暂存目录中的恢复文件受熔断保护：同一文件连续 3 次导出失败后后续尝试直接拒绝；检查后删除该目录中的 `.recovery-state` 可重试，成功导出会清除状态。

## 预览

`preview` 支持图片和不超过 1 MiB 的 UTF-8 文本（TXT、Markdown、CSV、JSON、TOML、LOG）。文档按纯文本展示，不执行脚本或加载外部资源。加减按钮调整显示比例，点击百分比复位。按下“置顶菜单”可请求桌面显示窗口菜单，GNOME 默认也可用 Alt+空格。选择“总在最前”切换置顶，是否提供该选项由合成器决定。

## 离线文字识别

`ltk-image ocr` 使用本机 Tesseract 5 可执行文件，默认路径为 `/usr/bin/tesseract`，默认语言目录为 `/usr/share/tesseract-ocr/5/tessdata`。程序不自动下载依赖。Ubuntu 24.04 对应包为 `tesseract-ocr`、`tesseract-ocr-chi-sim` 和 `tesseract-ocr-eng`。也可通过 `--engine` 与 `--tessdata` 指向受信任的本地解包目录。

```bash
target/release/ltk-image ocr page.png -o page.txt
target/release/ltk-image ocr page.png --crop 40,80,720,400 --lang eng -o region.txt
target/release/ltk-image ocr table.png --grid 3x2 --timeout 45 -o cells.tsv
```

默认依次启用简体中文和英文。重复指定 `--lang` 可选择最多四种语言。内置 SHA-256 对应 Ubuntu noble 语言包 1:4.1.0-2，其他版本或语言须使用 `--lang 名称=可信SHA256` 指定独立核验过的摘要。单模型上限 64 MiB。程序校验后将同一份模型字节复制到临时私有目录，工作进程仅接收裁剪后重新编码的 PNG。只使用可信的程序和模型，子进程不具备系统沙箱隔离。

默认按一个文本块识别。`--grid 行数x列数` 对裁剪后的图像等分，按行逐格识别并导出 UTF-8 TSV，最多 64 格。适合无合并单元格的等宽等高表格，不自动推断表格结构。单元格换行和制表符折叠为空格，可能被表格软件解释为公式的前缀加单引号。结果限制 1 MiB，文件私有且拒绝覆盖。默认超时 30 秒，可配置 1 至 120 秒。Ctrl+C 或超时会停止工作进程，取消在同步图像处理步骤结束时生效。

`scripts/measure_ocr.py` 使用 Pillow 和 Noto Sans CJK 生成固定的中英文、混排、区域及规则表格样本。传入新建目录路径、`--engine` 和 `--tessdata` 后，每项运行三轮，记录耗时、子进程 CPU 时间、非空白字符编辑距离和整段匹配结果。

## 翻译工作台

`ltk-image translate` 在同一套命令行参数下支持文本文件、截图和 Slint 工作台。默认英译中，语言方向用 `--from` 与 `--to` 设置。桌面版使用 `cargo build --locked -p ltk-image --features desktop-gui` 构建。默认跟随系统配色，也可以用 `--theme light` 或 `--theme dark` 仅切换本次工作台。

### 本地翻译

准备可信的 Argos Translate CLI 与所需语言方向的本地模型。工具不下载模型。默认从 XDG 用户数据目录下的 `argos-translate/packages` 加载，可通过 `--packages` 指定其他目录。以下命令假定 `argos-translate` 已在 PATH 中。

```bash
ARGOS="$(command -v argos-translate)"
target/debug/ltk-image translate --workbench --local "$ARGOS" -o translation.txt
target/debug/ltk-image translate notes.txt --local "$ARGOS" --glossary terms.tsv -o notes-zh.txt
target/debug/ltk-image translate screen.png --image --lang eng --local "$ARGOS" --workbench -o screen-zh.png
```

工作台允许编辑左侧文本，执行翻译后在右侧对照。指定 `-o` 后可用“保存结果”写入新文件，未指定时只预览。命令行模式直接写入指定文件。输出默认为私有权限并拒绝覆盖。修改原文后需重新翻译。

`--image` 在本地调用 Tesseract 获取文字框，按行翻译并在框内以白底深色字绘制，导出扁平化 PNG。识别语言用 `--lang` 指定，模型和程序参数沿用 OCR 命令。默认字体为 Droid Sans Fallback，另用 DejaVu Sans 补全字形，可通过 `--font` 指定可信 TrueType 字体。文字过长、字号过小或缺字时会中止。未识别内容仍保留在原位置，输出不能用于隐私脱敏。

### 术语与边界

术语表使用 UTF-8 TSV，每行依次为原词、一个制表符、指定译法；文件不超过 128 KiB，最多 512 项。区分大小写，优先匹配最长原词，英文检查单词边界。匹配结果和纯数字、标点片段在本机直接拼回。同批重复片段只翻译一次。分段会减少上下文，建议把固定短语整体写入术语表。文本限 16 KiB、512 行，截图限 128 个文字框。每次最多翻译 128 个不同片段，在线最多 32 个。

### 在线授权和失败回退

默认不联网。在线调用需要指定接口并显式传入 `--allow-network`。工作台还需要点击“同意发送文本并翻译”。本地 OCR 的未匹配文本也属于发送内容，请先检查图片是否包含敏感信息。原图、文件路径和术语表不会作为请求上传。

- `--endpoint` 接收 LibreTranslate 兼容的完整翻译地址。工具通过系统 `/usr/bin/curl` 发送表单 POST，只接受 HTTPS 或字面回环地址 `127.0.0.1` / `[::1]` 上的 HTTP，不跟随跳转。地址不得带用户名、密码、查询或片段。使用 `--key-file` 读取私有的单行密钥文件，推荐权限 0600。不要把密钥写入命令行或地址。
- `--mymemory` 使用 MyMemory 公共 GET 接口，单个片段最多 500 字节。文字出现在查询参数中，服务端可能记录，仅适用于明确允许公开的文本。
- 同时指定在线接口与 `--local` 时优先在线。在线最多占剩余时间的一半，失败时由本地模型重新处理整批，状态栏或标准错误标明回退。未指定本地后端时直接报错。本地失败不会自动发送到网络。
- `--timeout` 默认为 45 秒，可设为 1 至 180 秒。可按 Ctrl+C 或点击“取消”。同步解码、渲染步骤结束后检查取消。取消不能撤回已经发送的请求。外部可执行文件须可信，工作进程不提供系统级网络沙箱。
