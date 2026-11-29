"""کنترل چرخهٔ عمر هستهٔ Xray — مثل `pompnet_xray.py` در PompNet.

مسئولیت‌ها: نوشتن کانفیگ، اعتبارسنجی با `xray run -test`، start/stop/restart،
و صحبت با API هسته (آمار و حذف فوری کاربر).

قاعده: این فایل هم مثل `xray_config.py` هیچ‌وقت `import app` نمی‌کند. مسیر
کانفیگ، باینری و پورت API یک‌بار با `configure()` تزریق می‌شوند و بعد همه‌جا
همان مقدار استفاده می‌شود (قبلاً در چند جا مسیر باینری دستی تکرار شده بود و
`VEGA_XRAY_BIN` در برخی مسیرها نادیده می‌ماند).
"""

import json
import os
import shutil
import subprocess
import sys
import time

# وضعیت سلامت آخرین اعتبارسنجی (پنل این را در /api/diag نشان می‌دهد)
STATE = {"config_ok": True, "config_error": "", "dropped": []}

_CFG = {
    "binary": None,          # None = تشخیص خودکار
    "config_path": None,     # مسیر فایل کانفیگ
    "api_port": 10085,
    "log": print,
}

# الگوی دقیق: فقط پروسهٔ خودِ هسته (نه هر چیزی که در cmdlineاش «xray» دارد)
_RUN_PATTERN = r"xray run -c"


def configure(binary=None, config_path=None, api_port=10085, log=None):
    """پیکربندی یک‌بارهٔ ماژول توسط پنل."""
    _CFG["binary"] = (binary or os.environ.get("VEGA_XRAY_BIN") or "").strip() or None
    _CFG["config_path"] = config_path
    _CFG["api_port"] = int(api_port)
    if log:
        _CFG["log"] = log


def _log(msg):
    try:
        _CFG["log"](msg)
    except Exception:
        pass


def config_path():
    return _CFG["config_path"]


def binary():
    """مسیر باینری Xray. اولویت: env → مسیر استاندارد ایمیج → PATH."""
    if _CFG["binary"]:
        return _CFG["binary"]
    for candidate in ("/usr/local/bin/xray/xray", "/usr/bin/xray"):
        if os.path.exists(candidate):
            return candidate
    return shutil.which("xray") or "xray"


def api_server():
    return f"127.0.0.1:{_CFG['api_port']}"


# ──────────────────────────────────────────────────────────────────────────
# اعتبارسنجی و نوشتن
# ──────────────────────────────────────────────────────────────────────────
def version():
    """نسخهٔ Xray به‌صورت رشته؛ '' اگر اجرا نشود."""
    try:
        r = subprocess.run([binary(), "-version"], capture_output=True, text=True, timeout=10)
        lines = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()
        return lines[0] if lines else ""
    except Exception:
        return ""


def test(path=None):
    """(ok, خروجی) از `xray run -test`."""
    target = path or config_path()
    try:
        r = subprocess.run([binary(), "run", "-test", "-c", target],
                           capture_output=True, text=True, timeout=30)
        return r.returncode == 0, ((r.stdout or "") + (r.stderr or "")).strip()
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


def write(config, path=None):
    """کانفیگ را روی دیسک می‌نویسد و مسیر را برمی‌گرداند."""
    target = path or config_path()
    with open(target, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)
    return target


def validate(drop_tags=("vless-xhttp-in",)):
    """کانفیگ را چک می‌کند؛ اگر باینری از ترنسپورت xhttp پشتیبانی نکند، آن inbound
    را حذف و دوباره تست می‌کند تا بقیهٔ کانفیگ‌ها سالم بمانند.

    خروجی: {"ok": bool, "error": str, "dropped": [tag, ...]}
    """
    ok, out = test()
    if ok:
        STATE.update(config_ok=True, config_error="", dropped=[])
        return dict(STATE)

    _log(f"[vega] ⚠ Xray config نامعتبر است:\n{out[-600:]}")

    for tag in drop_tags:
        try:
            cfg = json.load(open(config_path(), encoding="utf-8"))
            kept = [i for i in cfg["inbounds"] if i.get("tag") != tag]
            if len(kept) == len(cfg["inbounds"]):
                continue
            cfg["inbounds"] = kept
            write(cfg)
            ok2, out2 = test()
            if ok2:
                STATE.update(config_ok=True, config_error="", dropped=[tag])
                _log(f"[vega] ⚠ «{tag}» غیرفعال شد (نسخهٔ Xray این ترنسپورت را "
                     f"پشتیبانی نمی‌کند) — بقیهٔ کانفیگ‌ها فعال‌اند. ایمیج را با Xray v25+ بساز.")
                return dict(STATE)
            out = out2
        except Exception as e:
            out = f"{type(e).__name__}: {e}"

    STATE.update(config_ok=False, config_error=out[-900:])
    _log(f"[vega] ✗ Xray با این کانفیگ بالا نمی‌آید: {STATE['config_error'][-300:]}")
    return dict(STATE)


def status():
    """خلاصهٔ وضعیت برای /api/diag."""
    return {
        "binary": binary(),
        "version": version(),
        "running": running(),
        "config_ok": STATE["config_ok"],
        "config_error": STATE["config_error"][-600:],
        "dropped_inbounds": list(STATE["dropped"]),
    }


# ──────────────────────────────────────────────────────────────────────────
# چرخهٔ عمر پروسه
# ──────────────────────────────────────────────────────────────────────────
def running():
    try:
        return subprocess.run(["pgrep", "-f", _RUN_PATTERN],
                              capture_output=True, text=True).returncode == 0
    except Exception:
        return False


def stop(wait=0.5):
    """کشتن پروسهٔ هسته (فقط همان، نه پروسهٔ پنل)."""
    try:
        subprocess.run(["pkill", "-9", "-f", _RUN_PATTERN], check=False)
        if wait:
            time.sleep(wait)
        return True
    except Exception:
        return False


def start():
    """هستن را با کانفیگ فعلی بالا می‌آورد. اگر باینری نبود، فقط لاگ می‌کند."""
    try:
        subprocess.Popen([binary(), "run", "-c", config_path()],
                         stdout=sys.stdout, stderr=sys.stderr)
        return True
    except Exception as e:
        _log(f"[vega] Xray start error: {e}")
        return False


def restart():
    """stop + start (کانفیگ باید قبلاً نوشته شده باشد)."""
    stop()
    return start()


def ensure():
    """اگر هسته بالا نیست، بالا بیاورش."""
    return True if running() else start()


# ──────────────────────────────────────────────────────────────────────────
# API هسته
# ──────────────────────────────────────────────────────────────────────────
def query_stats(reset=True):
    """آمار مصرف هر کاربر: {email: bytes} — با `-reset=true` شمارنده صفر می‌شود."""
    stats = {}
    cmd = [binary(), "api", "statsquery", f"--server={api_server()}", "-pattern=user>>>"]
    if reset:
        cmd.append("-reset=true")
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=5)
        if r.returncode != 0:
            return stats
        for item in json.loads(r.stdout).get("stat", []):
            parts = item.get("name", "").split(">>>")
            if len(parts) >= 4 and parts[0] == "user":
                stats[parts[1]] = stats.get(parts[1], 0) + int(item.get("value", 0))
    except Exception:
        pass
    return stats


def reset_user_stats(email):
    """صفرکردن شمارندهٔ یک کاربر (برای reset از پنل)."""
    for direction in ("uplink", "downlink"):
        try:
            subprocess.run([binary(), "api", "statsquery", f"--server={api_server()}",
                            "-reset=true",
                            f"-pattern=user>>>{email}>>>traffic>>>{direction}"],
                           capture_output=True, timeout=3)
        except Exception:
            pass


def remove_user(email, tags=("vless-in", "vless-xhttp-in")):
    """حذف فوری کاربر از هسته از راه API — بدون ری‌استارت و بدون قطع بقیهٔ کاربران.

    همان کاری که `enforce.go` در WhitePanel با موتور خودش می‌کرد؛ اینجا خودِ Xray
    با HandlerService انجامش می‌دهد. اگر هیچ tag‌ای موفق نشد → False (پنل آن‌وقت
    به ری‌استارت کامل fallback می‌کند).
    """
    ok = False
    for tag in tags:
        try:
            r = subprocess.run([binary(), "api", "rmu", f"--server={api_server()}",
                                f"-tag={tag}", email],
                               capture_output=True, text=True, timeout=10)
            ok = ok or (r.returncode == 0)
        except Exception:
            pass
    return ok
