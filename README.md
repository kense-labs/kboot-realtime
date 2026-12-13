# kboot-realtime

100% Pure-K realtime messaging, WebSocket, and SSE fan-out package for [**KBoot**](https://github.com/kense-labs/kboot) — the full-stack web and microservices framework for the [K programming language](https://github.com/kense-labs/klang).

## Core Capabilities

- **Module**: `kboot_realtime` (`kboot_realtime.k`) — zero custom C/C++ wrappers.
- **WebSockets & Rooms**: Pure-K RFC 6455 WebSocket handshake (SHA-1) and live TCP framing (`ws_upgrade_request`, `ws_send_text`, `ws_recv_frame`), room broadcast `WsHub`, and `PresenceRegistry`.
- **Pub/Sub & SSE Fan-Out**: Pure-K Redis RESP2 client and fixed-capacity circular-ring `WakeHub` for low-latency SSE fan-out.

## Development & Testing

Mounted as a Git submodule at `packages/kboot-realtime` inside [`kense-labs/kboot`](https://github.com/kense-labs/kboot):

```bash
git clone --recursive https://github.com/kense-labs/kboot.git
cd kboot/packages/kboot-realtime
k test --locked
```

## License

MIT © Kense Labs
