"""لایهٔ اجرایی مشترک: مسیر تونل اختصاصی هر کاربر + ردیابی کاربران آنلاین.

معادل `pompnet_runtime.py` در PompNet (آن‌جا رلهٔ WS و شمارش اتصال‌ها؛ اینجا
مسیر per-user و ردیابی آنلاین، چون تونل را nginx+Xray هندل می‌کند).

قاعده: بدون import از پنل؛ همهٔ ورودی‌ها با `configure()` تزریق می‌شوند.
"""

import hashlib
import hmac
import re
import time

_TOKEN_RE = re.compile(r"[0-9a-f]{12}")

_CFG = {
    "secret_key": b"",
    "paths": {"vless": "", "xhttp": ""},
    "peruser": True,
}

ONLINE = {}


def configure(secret_key, vless_path, xhttp_path, peruser=True):
    _CFG["secret_key"] = str(secret_key).encode()
    _CFG["paths"] = {"vless": vless_path, "xhttp": xhttp_path}
    _CFG["peruser"] = bool(peruser)


def canonical_path(kind):
    return _CFG["paths"].get(kind, "")


def token_for(uuid_str, kind):
    """توکن ۱۶ کاراکتریِ مسیر یک کاربر: HMAC(SECRET_KEY, "kind:uuid")."""
    return hmac.new(_CFG["secret_key"], f"{kind}:{uuid_str}".encode(),
                    hashlib.sha256).hexdigest()[:16]


def tunnel_path(uuid_str, kind):
    """مسیر اختصاصی یک کاربر (خارج از حالت per-user: مسیر مشترک برمی‌گردد)."""
    canonical = canonical_path(kind)
    if not _CFG["peruser"] or not uuid_str:
        return canonical
    return _TOKEN_RE.sub(token_for(uuid_str, kind), canonical, count=1)


def path_regex(canonical):
    """regex کاملِ nginx برای مسیر per-user: توکنِ ثابت → ۱۶ هگز دلخواه.

    خروجی عیناً همان چیزی است که nginx در `location ~` می‌گیرد (`^...$`).
    """
    match = _TOKEN_RE.search(canonical)
    if not match:
        return "^" + re.escape(canonical) + "$"
    head, tail = canonical[:match.start()], canonical[match.end():]
    return "^" + re.escape(head) + "[0-9a-f]{16}" + re.escape(tail) + "$"


# ──────────────────────────────────────────────────────────────────────────
# ردیابی آنلاین (پر شدن با stats collector، خواندن با داشبورد)
# ──────────────────────────────────────────────────────────────────────────
def mark_online(name, when=None):
    ONLINE[name] = when or time.time()


def last_seen(name):
    return ONLINE.get(name, 0)


def is_online(name, threshold=90):
    return (time.time() - last_seen(name)) < threshold


def online_count(threshold=90):
    now = time.time()
    return sum(1 for ts in ONLINE.values() if (now - ts) < threshold)


def clear():
    ONLINE.clear()
