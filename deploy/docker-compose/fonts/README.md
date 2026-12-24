# Collabora Online 离线中文字体目录

内网无外网环境时，必须在本目录放入开源中文字体（`.ttf` / `.otf`），例如：

- **Noto Sans CJK SC**（思源黑体）
- **Noto Serif CJK SC**（思源宋体）
- **WenQuanYi Micro Hei**（文泉驿微米黑）

放置后启动或重启 `collabora` 容器，字体将自动以只读方式挂载至 `/opt/collaboraoffice/share/fonts/truetype/local`，防止打开中文 Word / PPT 时出现 `□□□` 方块乱码。
