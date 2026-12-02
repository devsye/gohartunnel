"""GoharTunnel core: framing, multiplexing, handshake, server and client."""
import asyncio
import hashlib
import hmac
import logging
import os
import socket
import struct

log = logging.getLogger("gohartunnel")

MAGIC = b"GHT1"
HDR = struct.Struct("!IBH")  # stream id, frame type, payload length
OPEN, DATA, CLOSE, WINDOW, PING = range(5)
CHUNK = 16384
INITIAL_WINDOW = 256 * 1024  # per-stream flow-control credit (bytes)
CONNECT_TIMEOUT = 10
HANDSHAKE_TIMEOUT = 5


def parse_hostport(value):
    host, sep, port = value.rpartition(":")
    if not sep or not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("invalid host:port %r" % value)
    return host.strip("[]"), int(port)


def format_hostport(host, port):
    return "[%s]:%d" % (host, port) if ":" in host else "%s:%d" % (host, port)


def _mac(key, nonce):
    return hmac.new(key, b"gohartunnel-v1" + nonce, hashlib.sha256).digest()


def _tune(writer):
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass


class Stream:
    __slots__ = ("q", "credit", "ev", "lw")

    def __init__(self):
        self.q = asyncio.Queue()
        self.credit = INITIAL_WINDOW
        self.ev = asyncio.Event()
        self.lw = None


class Mux:
    """Many independent byte streams over one reader/writer pair."""

    def __init__(self, reader, writer, max_streams=1024):
        self.r, self.w = reader, writer
        self.streams = {}
        self.max_streams = max_streams
        self.dead = False
        self.task = None
        self._lock = asyncio.Lock()
        self._next = 1
        self._tasks = set()

    def start(self, on_open=None):
        self.task = asyncio.ensure_future(self.run(on_open))
        return self.task

    def new_stream(self):
        sid, self._next = self._next, self._next + 1
        self.streams[sid] = Stream()
        return sid

    async def send(self, sid, ftype, data=b""):
        if self.dead:
            raise ConnectionError("tunnel closed")
        async with self._lock:
            self.w.write(HDR.pack(sid, ftype, len(data)) + data)
            await self.w.drain()

    async def _write_data(self, sid, st, data):
        while st.credit < len(data):
            if self.dead:
                raise ConnectionError("tunnel closed")
            st.ev.clear()
            await st.ev.wait()
        if self.dead:
            raise ConnectionError("tunnel closed")
        st.credit -= len(data)
        await self.send(sid, DATA, data)

    async def relay(self, sid, lr, lw):
        """Pump bytes between a local socket and stream `sid` until both sides finish."""
        st = self.streams[sid]
        st.lw = lw

        async def up():
            try:
                while True:
                    data = await lr.read(CHUNK)
                    if not data:
                        break
                    await self._write_data(sid, st, data)
            except OSError:
                pass
            finally:
                try:
                    await self.send(sid, CLOSE)
                except OSError:
                    pass

        async def down():
            try:
                while True:
                    data = await st.q.get()
                    if data is None:
                        break
                    lw.write(data)
                    await lw.drain()
                    await self.send(sid, WINDOW, struct.pack("!I", len(data)))
            except OSError:
                pass
            finally:
                try:
                    if lw.can_write_eof():
                        lw.write_eof()
                except OSError:
                    pass

        try:
            await asyncio.gather(up(), down())
        finally:
            self.streams.pop(sid, None)
            lw.close()

    async def run(self, on_open=None):
        try:
            while True:
                sid, ftype, n = HDR.unpack(await self.r.readexactly(HDR.size))
                data = await self.r.readexactly(n) if n else b""
                if ftype == PING:
                    continue
                if ftype == OPEN:
                    if on_open is None:
                        continue
                    if len(self.streams) >= self.max_streams:
                        await self.send(sid, CLOSE)
                        continue
                    self.streams[sid] = Stream()
                    t = asyncio.ensure_future(on_open(self, sid, data.decode("utf-8", "replace")))
                    self._tasks.add(t)
                    t.add_done_callback(self._tasks.discard)
                    continue
                st = self.streams.get(sid)
                if st is None:
                    continue
                if ftype == DATA:
                    st.q.put_nowait(data)
                elif ftype == CLOSE:
                    st.q.put_nowait(None)
                elif ftype == WINDOW and n == 4:
                    st.credit += struct.unpack("!I", data)[0]
                    st.ev.set()
        finally:
            self.dead = True
            for st in list(self.streams.values()):
                st.q.put_nowait(None)
                st.ev.set()
                if st.lw is not None:
                    st.lw.close()
            self.w.close()

    def close(self):
        self.w.close()


# --------------------------------------------------------------------- server
async def serve(host, port, key, target=None, allow_any=False, ssl_ctx=None, max_streams=1024):
    """Start a tunnel server. Returns an asyncio.Server.

    target     fixed "host:port" every stream is forwarded to (safe default).
    allow_any  also accept client-chosen destinations (needed for SOCKS mode).
    """
    if not target and not allow_any:
        raise ValueError("either target or allow_any is required")
    fixed = parse_hostport(target) if target else None

    async def on_open(mux, sid, dest):
        try:
            if dest:
                if not allow_any:
                    raise PermissionError("client-chosen destinations are disabled")
                hostport = parse_hostport(dest)
            elif fixed:
                hostport = fixed
            else:
                raise PermissionError("no fixed target configured")
            lr, lw = await asyncio.wait_for(asyncio.open_connection(*hostport), CONNECT_TIMEOUT)
        except (OSError, ValueError, asyncio.TimeoutError) as e:
            log.info("stream %d refused: %s", sid, e)
            mux.streams.pop(sid, None)
            try:
                await mux.send(sid, CLOSE)
            except OSError:
                pass
            return
        _tune(lw)
        await mux.relay(sid, lr, lw)

    async def handle(r, w):
        peer = w.get_extra_info("peername")
        _tune(w)
        try:
            nonce = os.urandom(16)
            w.write(MAGIC + nonce)
            await w.drain()
            got = await asyncio.wait_for(r.readexactly(32), HANDSHAKE_TIMEOUT)
            if not hmac.compare_digest(got, _mac(key, nonce)):
                log.warning("authentication failed from %s", peer)
                return
            w.write(b"\x01")
            await w.drain()
            log.info("client connected: %s", peer)
            mux = Mux(r, w, max_streams)
            mux.start(on_open)
            await mux.task
        except (OSError, EOFError, asyncio.TimeoutError):
            pass
        finally:
            w.close()
            log.info("client disconnected: %s", peer)

    return await asyncio.start_server(handle, host, port, ssl=ssl_ctx)


# --------------------------------------------------------------------- client
async def connect(host, port, key, ssl_ctx=None, server_hostname=None):
    """Open an authenticated tunnel and return its running Mux."""
    r, w = await asyncio.wait_for(
        asyncio.open_connection(
            host, port, ssl=ssl_ctx, server_hostname=(server_hostname or host) if ssl_ctx else None
        ),
        CONNECT_TIMEOUT,
    )
    try:
        head = await asyncio.wait_for(r.readexactly(len(MAGIC) + 16), HANDSHAKE_TIMEOUT)
        if head[: len(MAGIC)] != MAGIC:
            raise ConnectionError("not a GoharTunnel server")
        w.write(_mac(key, head[len(MAGIC):]))
        await w.drain()
    except BaseException:
        w.close()
        raise
    try:
        await asyncio.wait_for(r.readexactly(1), HANDSHAKE_TIMEOUT)
    except EOFError:
        w.close()
        raise PermissionError("authentication failed (wrong key?)")
    _tune(w)
    mux = Mux(r, w)
    mux.start()
    return mux


async def _socks5(lr, lw):
    """Minimal SOCKS5 (no auth, CONNECT only). Returns b"host:port" or None."""
    ver, n = await lr.readexactly(2)
    if ver != 5:
        return None
    await lr.readexactly(n)
    lw.write(b"\x05\x00")
    ver, cmd, _, atyp = await lr.readexactly(4)
    if cmd != 1:
        lw.write(b"\x05\x07\x00\x01" + bytes(6))
        await lw.drain()
        return None
    if atyp == 1:
        host = socket.inet_ntoa(await lr.readexactly(4))
    elif atyp == 3:
        host = (await lr.readexactly((await lr.readexactly(1))[0])).decode("utf-8", "replace")
    elif atyp == 4:
        host = socket.inet_ntop(socket.AF_INET6, await lr.readexactly(16))
    else:
        lw.write(b"\x05\x08\x00\x01" + bytes(6))
        await lw.drain()
        return None
    port = int.from_bytes(await lr.readexactly(2), "big")
    lw.write(b"\x05\x00\x00\x01" + bytes(6))
    await lw.drain()
    return format_hostport(host, port).encode()


class Client:
    """Local listener that forwards every connection through a persistent tunnel."""

    def __init__(self, server_host, server_port, key, listen_host="127.0.0.1", listen_port=1081,
                 socks=False, ssl_ctx=None, server_hostname=None, ping_interval=15):
        self.server = (server_host, server_port)
        self.key = key
        self.listen = (listen_host, listen_port)
        self.socks = socks
        self.ssl_ctx = ssl_ctx
        self.server_hostname = server_hostname
        self.ping_interval = ping_interval
        self.mux = None
        self.ready = asyncio.Event()
        self.listener = None
        self._task = None

    @property
    def port(self):
        return self.listener.sockets[0].getsockname()[1]

    async def start(self):
        self.listener = await asyncio.start_server(self._handle, *self.listen)
        self._task = asyncio.ensure_future(self._loop())

    async def _handle(self, lr, lw):
        mux = self.mux
        if mux is None or mux.dead:
            lw.close()
            return
        _tune(lw)
        sid = None
        try:
            dest = b""
            if self.socks:
                dest = await _socks5(lr, lw)
                if dest is None:
                    lw.close()
                    return
            sid = mux.new_stream()
            await mux.send(sid, OPEN, dest)
        except (OSError, EOFError):
            if sid is not None:
                mux.streams.pop(sid, None)
            lw.close()
            return
        await mux.relay(sid, lr, lw)

    async def _ping(self, mux):
        try:
            while True:
                await asyncio.sleep(self.ping_interval)
                await mux.send(0, PING)
        except OSError:
            pass

    async def _loop(self):
        delay = 1
        while True:
            try:
                self.mux = await connect(*self.server, self.key, self.ssl_ctx, self.server_hostname)
                self.ready.set()
                delay = 1
                log.info("tunnel up (%s:%d)", *self.server)
                pinger = asyncio.ensure_future(self._ping(self.mux))
                try:
                    await self.mux.task
                finally:
                    pinger.cancel()
            except asyncio.CancelledError:
                raise
            except (OSError, EOFError, asyncio.TimeoutError) as e:
                self.ready.clear()
                log.warning("tunnel down: %s; retrying in %ds", e or type(e).__name__, delay)
            await asyncio.sleep(delay)
            delay = min(delay * 2, 30)

    async def close(self):
        if self._task:
            self._task.cancel()
        if self.listener:
            self.listener.close()
        if self.mux:
            self.mux.close()
