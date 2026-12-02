"""Command line interface: `gohartunnel server|client|genkey`."""
import argparse
import asyncio
import logging
import os
import secrets
import ssl
import sys

from . import __version__
from .core import Client, parse_hostport, serve

MIN_KEY_LEN = 16
log = logging.getLogger("gohartunnel")


def _key(args):
    if args.key_file:
        with open(args.key_file, "rb") as f:
            key = f.read().strip()
    elif os.environ.get("GOHARTUNNEL_KEY"):
        key = os.environ["GOHARTUNNEL_KEY"].encode()
    elif args.key:
        key = args.key.encode()
    else:
        sys.exit("error: provide a key via --key-file, GOHARTUNNEL_KEY or --key (see `gohartunnel genkey`)")
    if len(key) < MIN_KEY_LEN:
        sys.exit("error: key must be at least %d characters (see `gohartunnel genkey`)" % MIN_KEY_LEN)
    return key


def _add_key_args(p):
    p.add_argument("--key-file", help="file containing the shared secret (recommended)")
    p.add_argument("--key", help="shared secret (visible in process list; prefer --key-file or GOHARTUNNEL_KEY)")


async def _run_server(args):
    ctx = None
    if args.cert:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(args.cert, args.pkey)
    else:
        log.warning("running WITHOUT TLS: traffic is not encrypted (use --cert/--pkey)")
    if args.allow_any:
        log.warning("--allow-any: clients may reach any host reachable from this server")
    host, port = parse_hostport(args.listen)
    srv = await serve(host, port, _key(args), target=args.target, allow_any=args.allow_any,
                      ssl_ctx=ctx, max_streams=args.max_streams)
    log.info("server listening on %s", args.listen)
    async with srv:
        await srv.serve_forever()


async def _run_client(args):
    ctx = None
    if args.tls:
        ctx = ssl.create_default_context(cafile=args.ca)
        if args.insecure:
            log.warning("--insecure: server certificate is NOT verified")
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
    else:
        log.warning("running WITHOUT TLS: traffic is not encrypted (use --tls)")
    sh, sp = parse_hostport(args.server)
    lh, lp = parse_hostport(args.listen)
    client = Client(sh, sp, _key(args), lh, lp, socks=args.socks, ssl_ctx=ctx, server_hostname=args.sni)
    await client.start()
    log.info("%s listening on %s", "SOCKS5 proxy" if args.socks else "forwarder", args.listen)
    await asyncio.Event().wait()


def main(argv=None):
    p = argparse.ArgumentParser(prog="gohartunnel", description="Multiplexing TCP tunnel.")
    p.add_argument("--version", action="version", version="gohartunnel " + __version__)
    p.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = p.add_subparsers(dest="mode", required=True)

    s = sub.add_parser("server", help="run the tunnel server")
    s.add_argument("--listen", default="0.0.0.0:4430", help="bind address (default 0.0.0.0:4430)")
    s.add_argument("--target", help="fixed host:port that every stream is forwarded to")
    s.add_argument("--allow-any", action="store_true", help="allow client-chosen destinations (SOCKS mode)")
    s.add_argument("--cert", help="TLS certificate (PEM)")
    s.add_argument("--pkey", help="TLS private key (PEM)")
    s.add_argument("--max-streams", type=int, default=1024)
    _add_key_args(s)

    c = sub.add_parser("client", help="run the tunnel client")
    c.add_argument("--server", required=True, help="server host:port")
    c.add_argument("--listen", default="127.0.0.1:1081", help="local bind address (default 127.0.0.1:1081)")
    c.add_argument("--socks", action="store_true", help="expose a SOCKS5 proxy (server needs --allow-any)")
    c.add_argument("--tls", action="store_true", help="connect using TLS")
    c.add_argument("--ca", help="CA / self-signed certificate to trust (PEM)")
    c.add_argument("--sni", help="TLS server name to verify (default: server host)")
    c.add_argument("--insecure", action="store_true", help="skip certificate verification (not recommended)")
    _add_key_args(c)

    sub.add_parser("genkey", help="print a strong random shared secret")

    args = p.parse_args(argv)
    if args.mode == "genkey":
        print(secrets.token_urlsafe(32))
        return 0
    if args.mode == "server" and not (args.target or args.allow_any):
        p.error("server needs --target HOST:PORT or --allow-any")
    if args.mode == "server" and bool(args.cert) != bool(args.pkey):
        p.error("--cert and --pkey must be used together")
    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    try:
        asyncio.run(_run_server(args) if args.mode == "server" else _run_client(args))
    except KeyboardInterrupt:
        pass
    return 0
