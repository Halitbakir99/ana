"""هدرهای امنیتی + محدودیت نرخ درخواست — معادل `pompnet_security.py` در PompNet.

WSGI خالص است (بدون Flask) تا هم روی پنل کار کند و هم در تست، بدون بالا آوردن اپ.

سه چیز:
  1) SecurityHeadersMiddleware — HSTS، nosniff، referrer، frame-options، COOP
  2) SlidingRateLimiter        — پنجرهٔ لغزان روی ورود پنل (ضد brute-force)
  3) install()                 — نصب هر دو روی هر WSGI app

محدودیت اتصال/نرخِ خودِ تونل جای دیگری است: در nginx (`limit_conn`/`limit_req`)،
چون ترافیک VLESS اصلاً از پایتون رد نمی‌شود.
"""

import threading
import time
from collections import deque

# هدرهایی که روی همهٔ پاسخ‌ها می‌نشیند
BASE_HEADERS = [
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "SAMEORIGIN"),
    ("Referrer-Policy", "no-referrer"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("X-Permitted-Cross-Domain-Policies", "none"),
]


class SecurityHeadersMiddleware:
    """هدرهای امنیتی را به هر پاسخ اضافه می‌کند (بدون دست‌زدن به بدنه)."""

    def __init__(self, wsgi_app, hsts=False, hsts_max_age=15552000):
        self.wsgi_app = wsgi_app
        self.hsts = hsts
        self.hsts_max_age = hsts_max_age

    def _headers_for(self, environ):
        headers = list(BASE_HEADERS)
        # HSTS فقط روی HTTPS واقعی؛ روی HTTP فرستادنش بی‌معنی و روی دامنهٔ
        # آزمایشی می‌تواند دردسر بسازد
        scheme = environ.get("HTTP_X_FORWARDED_PROTO") or environ.get("wsgi.url_scheme", "http")
        if self.hsts and scheme.split(",")[0].strip().lower() == "https":
            headers.append(("Strict-Transport-Security",
                            f"max-age={self.hsts_max_age}; includeSubDomains"))
        return headers

    def __call__(self, environ, start_response):
        extra = self._headers_for(environ)

        def _start(status, headers, exc_info=None):
            existing = {h[0].lower() for h in headers}
            for name, value in extra:
                if name.lower() not in existing:
                    headers.append((name, value))
            return start_response(status, headers, exc_info)

        return self.wsgi_app(environ, _start)


class SlidingRateLimiter:
    """پنجرهٔ لغزان ساده و thread-safe: حداکثر `limit` رویداد در `window` ثانیه."""

    def __init__(self, limit=10, window=60.0):
        self.limit = int(limit)
        self.window = float(window)
        self._hits = {}
        self._lock = threading.Lock()

    def allow(self, key):
        if self.limit <= 0:
            return True
        now = time.time()
        with self._lock:
            bucket = self._hits.setdefault(key, deque())
            while bucket and (now - bucket[0]) > self.window:
                bucket.popleft()
            if len(bucket) >= self.limit:
                return False
            bucket.append(now)
            # هر چند وقت، کلیدهای بی‌مصرف را دور بریز تا حافظه رشد نکند
            if len(self._hits) > 4096:
                for k in [k for k, v in self._hits.items() if not v or (now - v[-1]) > self.window]:
                    self._hits.pop(k, None)
            return True


class LoginRateLimit:
    """محدودیت نرخ روی درخواست‌های POST مسیر ورود (ضد حملهٔ رمز)."""

    BODY = (b"<!doctype html><meta charset=utf-8><title>Too many requests</title>"
            b"<style>body{font:16px system-ui;background:#f4f8ff;color:#11203c;"
            b"display:grid;place-items:center;height:100vh;margin:0}"
            b"div{background:#fff;padding:28px 32px;border-radius:16px;"
            b"box-shadow:0 8px 30px #1231;max-width:420px;text-align:center}</style>"
            b"<div><h2>Too many attempts</h2>"
            b"<p>Too many login attempts from this address. Please wait a minute and try again.</p></div>")

    def __init__(self, wsgi_app, paths=(), limit=10, window=60.0):
        self.wsgi_app = wsgi_app
        self.paths = tuple(p for p in paths if p)
        self.limiter = SlidingRateLimiter(limit=limit, window=window)

    def _is_guarded(self, environ):
        if environ.get("REQUEST_METHOD", "").upper() != "POST":
            return False
        path = (environ.get("PATH_INFO") or "").rstrip("/") or "/"
        return any(path == p.rstrip("/") or path.endswith(p) for p in self.paths)

    def __call__(self, environ, start_response):
        if self._is_guarded(environ):
            ip = (environ.get("REMOTE_ADDR") or "?")
            if not self.limiter.allow(ip):
                start_response("429 Too Many Requests", [
                    ("Content-Type", "text/html; charset=utf-8"),
                    ("Content-Length", str(len(self.BODY))),
                    ("Retry-After", str(int(self.limiter.window))),
                ])
                return [self.BODY]
        return self.wsgi_app(environ, start_response)


def install(wsgi_app, login_paths=(), login_limit=10, login_window=60.0,
            hsts=True, hsts_max_age=15552000):
    """محدودیت ورود + هدرهای امنیتی را روی یک WSGI app نصب می‌کند."""
    wrapped = wsgi_app
    if login_paths:
        wrapped = LoginRateLimit(wrapped, login_paths, login_limit, login_window)
    return SecurityHeadersMiddleware(wrapped, hsts=hsts, hsts_max_age=hsts_max_age)
