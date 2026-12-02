# Changelog

## 1.0.0
- Multiplexed TCP streams over one persistent connection
- Per-stream credit-based flow control (no head-of-line memory blow-up)
- HMAC-SHA256 challenge/response authentication
- Optional TLS (server certificate, client verification / pinning)
- Fixed-target forwarding and SOCKS5 mode (`--allow-any`)
- Keep-alive pings and automatic reconnect with backoff
- Zero dependencies, Python 3.8+, runs on Termux
