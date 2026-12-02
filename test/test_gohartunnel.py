import asyncio
import hashlib
import os
import shutil
import ssl
import subprocess
import tempfile
import unittest

from gohartunnel.core import Client, connect, serve

KEY = b"0123456789abcdef-test-key"


async def echo_server():
    async def h(r, w):
        try:
            while True:
                d = await r.read(65536)
                if not d:
                    break
                w.write(d)
                await w.drain()
        finally:
            w.close()
    return await asyncio.start_server(h, "127.0.0.1", 0)


def port(srv):
    return srv.sockets[0].getsockname()[1]


async def roundtrip(p, size):
    r, w = await asyncio.open_connection("127.0.0.1", p)
    data = os.urandom(size)

    async def writer():
        w.write(data)
        await w.drain()
    t = asyncio.ensure_future(writer())
    got = await asyncio.wait_for(r.readexactly(size), 20)
    await t
    w.close()
    return hashlib.sha256(got).digest() == hashlib.sha256(data).digest()


async def socks_connect(p, host, pt):
    r, w = await asyncio.open_connection("127.0.0.1", p)
    w.write(b"\x05\x01\x00")
    await r.readexactly(2)
    h = host.encode()
    w.write(b"\x05\x01\x00\x03" + bytes([len(h)]) + h + pt.to_bytes(2, "big"))
    await r.readexactly(10)
    return r, w


class Base(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.closers = []

    async def asyncTearDown(self):
        for c in self.closers:
            res = c()
            if asyncio.iscoroutine(res):
                await res

    async def setup_pair(self, target=True, allow_any=False, socks=False, srv_ctx=None, cli_ctx=None, sni=None):
        echo = await echo_server()
        self.closers.append(echo.close)
        srv = await serve("127.0.0.1", 0, KEY, target="127.0.0.1:%d" % port(echo) if target else None,
                          allow_any=allow_any, ssl_ctx=srv_ctx)
        self.closers.append(srv.close)
        cli = Client("127.0.0.1", port(srv), KEY, "127.0.0.1", 0, socks=socks, ssl_ctx=cli_ctx, server_hostname=sni)
        await cli.start()
        self.closers.append(cli.close)
        await asyncio.wait_for(cli.ready.wait(), 5)
        return echo, srv, cli


class TunnelTests(Base):
    async def test_forward_many_parallel_streams(self):
        _, _, cli = await self.setup_pair()
        results = await asyncio.gather(*[roundtrip(cli.port, 600_000) for _ in range(12)])
        self.assertTrue(all(results))

    async def test_transfer_larger_than_flow_control_window(self):
        _, _, cli = await self.setup_pair()
        self.assertTrue(await roundtrip(cli.port, 4_000_000))

    async def test_wrong_key_rejected(self):
        _, srv, _ = await self.setup_pair()
        with self.assertRaises(PermissionError):
            await connect("127.0.0.1", port(srv), b"another-wrong-key-123")

    async def test_socks5(self):
        echo, _, cli = await self.setup_pair(target=False, allow_any=True, socks=True)
        r, w = await socks_connect(cli.port, "127.0.0.1", port(echo))
        w.write(b"hello")
        self.assertEqual(await asyncio.wait_for(r.readexactly(5), 5), b"hello")
        w.close()

    async def test_dynamic_destination_refused_without_allow_any(self):
        echo, _, cli = await self.setup_pair(target=True, allow_any=False, socks=True)
        r, w = await socks_connect(cli.port, "127.0.0.1", port(echo))
        w.write(b"hello")
        self.assertEqual(await asyncio.wait_for(r.read(10), 5), b"")
        w.close()

    async def test_unreachable_target_closes_stream(self):
        _, srv, _ = await self.setup_pair()
        cli = Client("127.0.0.1", port(srv), KEY, "127.0.0.1", 0, socks=True)
        await cli.start()
        self.closers.append(cli.close)
        await asyncio.wait_for(cli.ready.wait(), 5)
        r, w = await socks_connect(cli.port, "127.0.0.1", 1)
        self.assertEqual(await asyncio.wait_for(r.read(10), 5), b"")
        w.close()


@unittest.skipUnless(shutil.which("openssl"), "openssl not available")
class TlsTests(Base):
    async def test_tls_with_pinned_certificate(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        crt, key = os.path.join(d, "c.pem"), os.path.join(d, "k.pem")
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", key,
                        "-out", crt, "-days", "2", "-subj", "/CN=gohartunnel.test",
                        "-addext", "subjectAltName=DNS:gohartunnel.test"],
                       check=True, capture_output=True)
        sctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        sctx.load_cert_chain(crt, key)
        cctx = ssl.create_default_context(cafile=crt)
        _, _, cli = await self.setup_pair(srv_ctx=sctx, cli_ctx=cctx, sni="gohartunnel.test")
        self.assertTrue(await roundtrip(cli.port, 500_000))


if __name__ == "__main__":
    unittest.main()
