# OneKVM Sunshine Extension

English | [简体中文](README.zh-CN.md)

Run a Sunshine GameStream host on OneKVM and connect to it with a Moonlight
client. The protocol runtime consumes OneKVM's encoded video and routes
keyboard, pointer, and gamepad input through its authenticated extension
control socket.

> **Build note:** This repository contains extension sources only. Release
> packages are built by the OpenEmbedded recipes in `onekvm-distro`; this
> repository does not provide a standalone release build.

## Features

- Sunshine GameStream host for Moonlight clients
- Pairing PIN shown in the extension settings
- H.264 or H.265 passthrough without decoding or re-encoding
- Keyboard, absolute or relative pointer, and USB gamepad input
- Configurable bind address, HTTP/HTTPS/RTSP ports, and encoder budget

The USB gamepad gadget is a Core setting. Enable **WebHID gamepad** in Advanced
settings before Moonlight controller input can reach the controlled host.

## Install and enable

The package name is `onekvm-extension-sunshine`. Install it through your
OneKVM distribution package or image, then manage it with the plugin manager:

```sh
onekvm-extension enable sunshine
onekvm-extension disable sunshine
```

The Sunshine service is off by default. Enable it in the extension settings,
then add the OneKVM address in Moonlight (HTTP port `47989`).

## Pair and connect

Open the **Sunshine** extension page, start the service, and add the device IP
in a Moonlight client. Moonlight shows a four-digit PIN; enter that PIN in the
extension page (**Moonlight PIN**) and save. After pairing, launch the
**OneKVM** app in Moonlight. The client must be able to reach the configured
HTTP, HTTPS and RTSP TCP ports and the GameStream UDP ports 47998–48000.

## Development

```sh
cargo test
```

## License

This project is licensed under the GNU General Public License v3.0. See
[`LICENSE`](LICENSE). The catalog icon is the official Sunshine mark from
[LizardByte/Sunshine](https://github.com/LizardByte/Sunshine).
