# kboot-realtime

Part of [**KBoot**](https://github.com/kense-labs/kboot) — the full-stack DDD web framework for the [K programming language](https://github.com/kense-labs/klang) (inspired by Laravel for Rust).

## Overview

- **Module**: `kboot_realtime` (`kboot_realtime.k`)
- **Description**: Pure-K RFC 6455 WebSocket handshake (SHA-1) & framing, Redis RESP2 client, and fixed-capacity circular-ring `WakeHub` SSE fan-out.

## Development & Testing

This repository is mounted as a Git submodule at `packages/kboot-realtime` inside [`kense-labs/kboot`](https://github.com/kense-labs/kboot):

```bash
git clone --recursive https://github.com/kense-labs/kboot.git
cd kboot/packages/kboot-realtime
k test --locked
```

## License

MIT © Kense Labs
