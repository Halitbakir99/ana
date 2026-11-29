"""رلهٔ WebSocket → TCP — همان کاری که `pompnet_runtime.py` در PompNet می‌کند.

معماری PompNet:
    کلاینت ──WS──► رلهٔ پایتون ──TCP خام──► Xray (inbound vless/tcp) ──► اینترنت

چرا چنین چیزی وجود دارد: Xray فقط مسیر ثابتِ WS را می‌شناسد و خودش توکن کاربر
را نمی‌فهمد. با گذاشتن یک رله در میانه، «اجازه‌دادن/ندادن به هر اتصال» پیش از
رسیدن به هسته انجام می‌شود: اعتبارسنجی مسیرِ کاربر، محدودیت نرخ handshake، و
سقف اتصال هم‌زمان.

این ماژول مستقل از Flask است (مثل بقیهٔ ماژول‌های هسته) و در یک thread با
event loop خودش اجرا می‌شود. حالت پیش‌فرض پنل، مسیر مستقیم nginx→Xray است
(`VEGA_CORE_MODE=native`)، و این رله با `VEGA_CORE_MODE=relay` روشن می‌شود.
"""

import asyncio
import threading
import time

_LEGACY_API = False
try:
    # API جدید (websockets 13+): هندلر فقط websocket می‌گیرد
    from websockets.asyncio.server import serve as ws_serve
    import websockets  # noqa: F401
except Exception:  # pragma: no cover
    try:
        # API قدیمی (websockets 10–12): هندلر (websocket, path)
        from websockets.server import serve as ws_serve  # type: ignore
        _LEGACY_API = True
    except Exception:
        ws_serve = None


class Relay:
    """رلهٔ WS↔TCP با سقف اتصال و محدودیت نرخ به‌ازای هر IP."""

    def __init__(self, listen_host="127.0.0.1", listen_port=10002,
                 upstream_host="127.0.0.1", upstream_port=10003,
                 max_connections=256, handshake_limit=60, handshake_window=60.0,
                 chunk=65536, log=print):
        self.listen = (listen_host, int(listen_port))
        self.upstream = (upstream_host, int(upstream_port))
        self.max_connections = int(max_connections)
        self.handshake_limit = int(handshake_limit)
        self.handshake_window = float(handshake_window)
        self.chunk = int(chunk)
        self.log = log

        self.authorize = None      # fn(path) -> bool  (توکن مسیر کاربر)
        self.ensure_core = None    # fn() -> bool     (سوپروایزر هسته، مثل ensure_xray)

        self.connections = 0
        self.peak = 0
        self.accepted = 0
        self.rejected_rate = 0
        self.rejected_busy = 0
        self.rejected_auth = 0
        self.bytes_up = 0
        self.bytes_down = 0
        self._hits = {}
        self._lock = threading.Lock()
        self._server = None
        self._thread = None
        self._loop = None
        self._ready = threading.Event()

    # ── آمار ──────────────────────────────────────────────────────────────
    def stats(self):
        return {
            "mode": "relay",
            "listen": f"{self.listen[0]}:{self.listen[1]}",
            "upstream": f"{self.upstream[0]}:{self.upstream[1]}",
            "active": self.connections,
            "peak": self.peak,
            "accepted": self.accepted,
            "rejected_rate_limit": self.rejected_rate,
            "rejected_busy": self.rejected_busy,
            "rejected_auth": self.rejected_auth,
            "bytes_up": self.bytes_up,
            "bytes_down": self.bytes_down,
        }

    def _rate_ok(self, ip):
        if self.handshake_limit <= 0:
            return True
        now = time.time()
        with self._lock:
            bucket = self._hits.setdefault(ip, [])
            bucket[:] = [t for t in bucket if (now - t) <= self.handshake_window]
            if len(bucket) >= self.handshake_limit:
                return False
            bucket.append(now)
            if len(self._hits) > 4096:
                for key in [k for k, v in self._hits.items() if not v]:
                    self._hits.pop(key, None)
            return True

    def _reserve(self):
        with self._lock:
            if self.connections >= self.max_connections:
                return False
            self.connections += 1
            self.accepted += 1
            self.peak = max(self.peak, self.connections)
            return True

    def _release(self):
        with self._lock:
            self.connections = max(0, self.connections - 1)

    # ── هندلر هر اتصال ────────────────────────────────────────────────────
    async def _handle(self, websocket):
        try:
            request = getattr(websocket, "request", None)
            raw_path = (getattr(request, "path", None)
                        or getattr(websocket, "path", "") or "")
            path = raw_path.split("?")[0]
            ip = "unknown"
            if request is not None and request.headers:
                ip = (request.headers.get("x-real-ip")
                      or (request.headers.get("x-forwarded-for") or "").split(",")[0].strip()
                      or "")
            if not ip:
                peer = websocket.remote_address
                ip = peer[0] if peer else "unknown"

            # ۱) توکن مسیر کاربر: پیش از هر کاری، مثل allowed_uuid در PompNet
            if self.authorize and not self.authorize(path):
                with self._lock:
                    self.rejected_auth += 1
                await websocket.close(code=1008, reason="inactive or expired link")
                return

            # ۲) محدودیت نرخ handshake برای هر IP
            if not self._rate_ok(ip):
                with self._lock:
                    self.rejected_rate += 1
                await websocket.close(code=1008, reason="rate limit")
                return

            # ۳) سقف اتصال هم‌زمان
            if not self._reserve():
                with self._lock:
                    self.rejected_busy += 1
                await websocket.close(code=1013, reason="server busy")
                return

            try:
                # ۴) سوپروایزر: اگر هسته خوابیده باشد، همین‌جا بیدارش کن
                if self.ensure_core and not self.ensure_core():
                    await websocket.close(code=1011, reason="core unavailable")
                    return

                try:
                    reader, writer = await asyncio.open_connection(*self.upstream)
                except Exception as e:
                    self.log(f"[relay] اتصال به هسته ناموفق: {e}")
                    await websocket.close(code=1011, reason="core unavailable")
                    return

                async def up():
                    async for message in websocket:
                        data = message if isinstance(message, (bytes, bytearray)) else None
                        if not data:
                            continue
                        writer.write(data)
                        await writer.drain()
                        self.bytes_up += len(data)

                async def down():
                    while True:
                        data = await reader.read(self.chunk)
                        if not data:
                            return
                        await websocket.send(data)
                        self.bytes_down += len(data)

                tasks = [asyncio.create_task(up()), asyncio.create_task(down())]
                done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
                for task in pending:
                    task.cancel()
                for task in done:
                    exc = task.exception()
                    if exc and not isinstance(exc, (ConnectionError, asyncio.CancelledError)):
                        self.log(f"[relay] خطای جریان: {type(exc).__name__}: {exc}")
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
            finally:
                self._release()
        except Exception as e:
            self.log(f"[relay] خطای اتصال: {type(e).__name__}: {e}")
        finally:
            try:
                await websocket.close()
            except Exception:
                pass

    # ── چرخهٔ عمر ─────────────────────────────────────────────────────────
    def _handler(self):
        """آداپتور امضای هندلر بین API جدید و قدیمی websockets."""
        if _LEGACY_API:
            async def legacy_handler(websocket, _path=None):
                await self._handle(websocket)
            return legacy_handler
        return self._handle

    async def _serve(self):
        self._server = await ws_serve(
            self._handler(), *self.listen,
            max_size=None,           # فریم VLESS می‌تواند بزرگ باشد
            compression=None,        # فشرده‌سازی هم CPU می‌خورد هم اثر انگشت می‌سازد
            ping_interval=None,      # پینگ اضافه روی تونل تولید نکن
            ping_timeout=None,
        )
        self._ready.set()
        await self._server.serve_forever()

    def start(self):
        """رله را در یک thread با event loop مستقل بالا می‌آورد."""
        if ws_serve is None:
            self.log("[relay] کتابخانهٔ websockets نصب نیست → رله اجرا نشد")
            return False
        if self._thread and self._thread.is_alive():
            return True

        def runner():
            self._loop = asyncio.new_event_loop()
            asyncio.set_event_loop(self._loop)
            try:
                self._loop.run_until_complete(self._serve())
            except Exception as e:
                self.log(f"[relay] متوقف شد: {type(e).__name__}: {e}")
            finally:
                try:
                    self._loop.close()
                except Exception:
                    pass

        self._thread = threading.Thread(target=runner, daemon=True, name="vega-relay")
        self._thread.start()
        self._ready.wait(10)
        return self._ready.is_set()

    def stop(self):
        if self._loop and self._server:
            try:
                asyncio.run_coroutine_threadsafe(self._close(), self._loop).result(5)
            except Exception:
                pass
        self._ready.clear()

    async def _close(self):
        if self._server:
            self._server.close()
            await self._server.wait_closed()
