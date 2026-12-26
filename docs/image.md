# 截图与图像工具

`ltk-image` 是独立的按需进程，退出后不保留后台监听或项目历史。使用 Rust 1.95 或更新版本。默认构建提供命令行功能，预览需要启用桌面特性。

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

## 预览

`preview` 支持图片和不超过 1 MiB 的 UTF-8 文本（TXT、Markdown、CSV、JSON、TOML、LOG）。文档按纯文本展示，不执行脚本或加载外部资源。加减按钮调整显示比例，点击百分比复位。按下“置顶菜单”可请求桌面显示窗口菜单，GNOME 默认也可用 Alt+空格。选择“总在最前”切换置顶，是否提供该选项由合成器决定。
