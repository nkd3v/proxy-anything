# Proxy Anything

A macOS app that creates a VPN interface and sends its traffic through the
**system proxy**. Programs that ignore the proxy setting (command-line tools, games,
many Electron and Python apps) then go through it as well.

It follows whatever is set in System Settings › Network › Proxies, whether a person or
an app such as Proton VPN Guest Proxy set it. SOCKS5 and HTTP (CONNECT) proxies work.

## Build and run

Needs macOS 13+, Go, and the Xcode Command Line Tools.

```sh
sh build.sh
open "dist/Proxy Anything.app"
open "dist/Proxy Anything.app" --args --on   # turn on at launch
```

Start your proxy first, then flip the switch. macOS asks for an administrator password
each time, because creating a network interface requires root. Nothing is installed and
nothing keeps running after you turn it off.

## What happens to each connection

| Connection | Path |
| --- | --- |
| TCP | Through the proxy |
| DNS | Through the proxy, as DNS over HTTPS to 1.1.1.1 (then 8.8.8.8, 9.9.9.9) |
| UDP | Through the proxy if it is SOCKS5 with UDP support. Otherwise blocked, or direct if you allow it |
| IPv6 | Through the proxy if it can reach IPv6. Otherwise refused, and apps use IPv4 |
| The proxy app's own traffic | Direct, or it would loop back into itself |
| The system proxy's bypass list, the local network | Direct |
| Other VPNs' private networks, such as Tailscale | Unchanged |
| Ping | Dropped, since proxies cannot carry it |

If the proxy stops, connections are **blocked** until it returns or you turn the app off.
Only DNS lookups go direct during that time, because the proxy app needs them to reconnect.

## Limits

- **Connections that were already open stay outside the proxy.** macOS keeps them on
  their original interface. The window lists the programs concerned; restart them.
- A program can bind to the physical network on purpose and avoid the tunnel.
- Proxies that need a password, and PAC files, are not supported.
- The app is signed ad hoc. The engine runs as root from inside the app bundle, so keep
  the app somewhere only you can write to.

## How it works

`app/` is the SwiftUI interface and `engine/` is a Go program that runs as root. The
engine opens a `utun` device, adds routes that cover the internet, and terminates
connections in a user-space network stack (gVisor), then opens each one again through
the proxy.

- **Cleaning up needs no code to run.** The routes belong to the interface and the DNS
  entry belongs to the engine's configuration session, so the system removes both when
  the process ends, even if it crashes. The engine ends when the app's socket closes.
- **Routes avoid `0.0.0.0/1` and `::/1`.** macOS takes any route to address zero for the
  default route, and sockets bound to the physical interface then stop working.
- **The engine checks itself.** It confirms that ordinary sockets really are routed into
  the tunnel, refuses to start if not, and warns if that changes later.

```sh
cd engine
go test -race .            # whole data path, in memory, no root
LIVE=1 go test -run Live -v .   # real traffic through this Mac's system proxy
```

## License

Copyright (C) 2026 nkd3v

Proxy Anything is free software: you can redistribute it and/or modify it under the
terms of the [GNU General Public License](LICENSE) as published by the Free Software
Foundation, either version 3 of the License, or (at your option) any later version.
If you distribute it or a modified version, you must provide the source code under the
same license. It comes without any warranty.

SPDX-License-Identifier: GPL-3.0-or-later
