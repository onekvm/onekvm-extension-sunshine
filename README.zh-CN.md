# OneKVM Sunshine 扩展

[English](README.md) | 简体中文

在 OneKVM 上运行 Sunshine GameStream 主机，再用 Moonlight 客户端连接。协议
运行时消费 OneKVM 的编码视频，并把键盘、指针和手柄输入送到已鉴权的扩展
控制套接字。

> **构建说明：** 本仓库只包含扩展源码。发布包由 `onekvm-distro` 的
> OpenEmbedded 配方构建；本仓库不提供独立的设备发布构建。

## 功能

- Sunshine GameStream 主机，可用 Moonlight 客户端连接
- 扩展设置页显示配对 PIN
- H.264 / H.265 直通，不解码不重编码
- 键盘、绝对/相对指针和 USB 手柄输入
- 可配置绑定地址、HTTP/HTTPS/RTSP 端口和编码器预算

USB 手柄功能在 Core 里。先在高级设置中打开 **WebHID 手柄**，Moonlight 的手柄
输入才能到达被控主机。

## 安装与启用

软件包名是 `onekvm-extension-sunshine`。通过 OneKVM 发行包或镜像安装后，用
插件管理器管理：

```sh
onekvm-extension enable sunshine
onekvm-extension disable sunshine
```

Sunshine 服务默认关闭。在扩展设置中启用后，在 Moonlight 里添加 OneKVM 地址
（HTTP 端口 `47989`）。

## 配对与连接

打开 **Sunshine** 扩展页并启动服务，然后在 Moonlight 客户端中加入设备 IP。
Moonlight 会显示四位 PIN；把这个 PIN 填进扩展页的 **Moonlight PIN** 并保存。
配对完成后启动 Moonlight 中的 **OneKVM** 应用。客户端需能访问已配置的
HTTP、HTTPS、RTSP TCP 端口及 GameStream UDP 端口 47998–48000。

## 开发

```sh
cargo test
```

## 许可证

本项目采用 GNU General Public License v3.0。见 [`LICENSE`](LICENSE)。目录图标是
[LizardByte/Sunshine](https://github.com/LizardByte/Sunshine) 的官方 Sunshine 标识。
