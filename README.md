# GoharTunnel

[![CI](https://github.com/devsye/gohartunnel/actions/workflows/ci.yml/badge.svg)](https://github.com/devsye/gohartunnel/actions)
![Python](https://img.shields.io/badge/python-3.8%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)

A small, fast, **dependency-free** TCP tunnel. One persistent connection carries many
multiplexed streams, so there is no new handshake for every connection. Runs anywhere Python
runs, including Termux on Android.

English | [فارسی](#فارسی)

## Features
- **Multiplexing**: unlimited logical streams over a single connection
- **Flow control**: per-stream credit window, so one slow stream cannot exhaust memory
- **Auth**: HMAC-SHA256 challenge/response with a random nonce (replay-resistant)
- **Encryption**: standard TLS 1.2+ (optional, strongly recommended)
- **Modes**: fixed-target port forwarding, or a SOCKS5 proxy
- **Resilient**: keep-alive pings, automatic reconnect with backoff
- **Zero dependencies**, Python 3.8+

## Install
```bash
pip install git+https://github.com/devsye/gohartunnel
# Termux: pkg install python git openssl-tool
```

## Quick start
```bash
gohartunnel genkey > key.txt                      # shared secret, copy to both sides

# TLS certificate on the server (self-signed example)
openssl req -x509 -newkey rsa:2048 -nodes -keyout key.pem -out cert.pem -days 365 \
  -subj "/CN=gohartunnel.local" -addext "subjectAltName=DNS:gohartunnel.local"
```

**Port forwarding** (local port 8080 → server → 127.0.0.1:80):
```bash
# server
gohartunnel server --listen 0.0.0.0:4430 --target 127.0.0.1:80 --key-file key.txt --cert cert.pem --pkey key.pem
# client (copy cert.pem to the client)
gohartunnel client --server SERVER_IP:4430 --listen 127.0.0.1:8080 --key-file key.txt \
  --tls --ca cert.pem --sni gohartunnel.local
```

**SOCKS5 proxy** (`127.0.0.1:1080`):
```bash
gohartunnel server --listen 0.0.0.0:4430 --allow-any --key-file key.txt --cert cert.pem --pkey key.pem
gohartunnel client --server SERVER_IP:4430 --listen 127.0.0.1:1080 --socks --key-file key.txt \
  --tls --ca cert.pem --sni gohartunnel.local
```

## Security notes
- Without `--cert/--pkey` and `--tls`, traffic is **not encrypted**; the tool warns you.
- The shared key must be at least 16 characters; use `gohartunnel genkey`.
- `--allow-any` lets clients reach anything the server can reach. Only enable it for clients you trust.
- Prefer `--key-file` or `GOHARTUNNEL_KEY` over `--key` (arguments are visible in the process list).
- GoharTunnel does not implement traffic obfuscation and does not try to hide that it is a tunnel.

## Protocol
Frame: `stream_id (4B) | type (1B) | length (2B) | payload`

| Type | Name   | Payload                              |
|------|--------|--------------------------------------|
| 0    | OPEN   | optional `host:port` destination     |
| 1    | DATA   | stream bytes (max 16 KiB per frame)  |
| 2    | CLOSE  | none (half-close, sender is done)    |
| 3    | WINDOW | 4B bytes consumed (flow-control credit) |
| 4    | PING   | none                                 |

Handshake: server sends `"GHT1" + nonce(16)`; client replies `HMAC-SHA256(key, "gohartunnel-v1"+nonce)`;
server answers `0x01` on success and closes on failure.

## Limitations / roadmap
- TCP only (UDP and QUIC transport are planned)
- SOCKS5: CONNECT only, no authentication, replies success before the remote connect completes
- No built-in benchmark suite yet

## Development
```bash
python -m unittest discover -s tests -v
```

## License
MIT

---

## فارسی

**GoharTunnel** یک تانل TCP سبک و سریع بدون هیچ وابستگی است. همه‌ی اتصال‌ها داخل **یک اتصال دائمی** multiplex می‌شن، پس برای هر اتصال جدید handshake تازه لازم نیست. روی Termux هم اجرا میشه.

### نصب و اجرا
```bash
pip install git+https://github.com/devsye/gohartunnel
gohartunnel genkey > key.txt     # این کلید باید روی سرور و کلاینت یکی باشه
```
دستورهای سرور و کلاینت (فوروارد پورت و SOCKS5) در بخش Quick start بالا هستن.

### نکات امنیتی
- بدون TLS ترافیک رمزنگاری نمیشه؛ حتماً از `--cert/--pkey` و `--tls` استفاده کن.
- کلید حداقل ۱۶ کاراکتر باشه (`gohartunnel genkey`).
- `--allow-any` فقط برای کلاینت‌های مورد اعتماد فعال بشه.
- این پروژه مخفی‌سازی یا obfuscation ترافیک ندارد.
