"""هستهٔ ساخت کانفیگ Xray — بدون هیچ وابستگی به Flask، دیتابیس یا متغیر محیطی.

این ماژول معادل `pompnet_xray.build_config()` در PompNet است: تمام ورودی‌ها از
بیرون می‌آید (`CoreSpec`)، بنابراین می‌شود صدها کانفیگ را در تست، بدون بالا
آوردن پنل و بدون لمس فایل، ساخت و بررسی کرد.

قاعده: این فایل هیچ‌وقت `import app` نمی‌کند. اگر چیزی از پنل لازم شد، آن را
به `CoreSpec` اضافه کن.
"""

from dataclasses import dataclass, field

# شبکه‌های خصوصی/لوکال — هرگز نباید از راه تونل در دسترس باشند (ضد SSRF)
PRIVATE_CIDRS = [
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
    "169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16",
    "::1/128", "fc00::/7", "fe80::/10",
]

# تشخیص دامنه از دل ترافیک؛ بدون آن قوانین «پروتکل: bittorrent» و «دامنه» بی‌اثرند
SNIFFING_DEFAULT = {
    "enabled": True,
    "destOverride": ["http", "tls", "quic"],
    "routeOnly": False,
}


@dataclass
class CoreSpec:
    """همهٔ آنچه برای ساختن کانفیگ لازم است، به‌صورت صریح و قابل تست."""

    # کاربران فعال: [{"id": uuid, "email": name, "level": 0}, ...]
    clients: list

    # مسیرهای تونل (nginx آن‌ها را از بیرون به همین مسیرها ترجمه می‌کند)
    vless_path: str = "/assets/js/chunk.js"
    xhttp_path: str = "/api/v1/upload/x"

    # پورت‌های داخلی؛ همه روی 127.0.0.1 و فقط از راه nginx در دسترس‌اند
    xray_port: int = 10000
    xhttp_port: int = 10004
    api_port: int = 10085
    # inbound VLESS خام روی TCP — فقط در حالت رله (VEGA_CORE_MODE=relay) ساخته
    # می‌شود؛ رلهٔ پایتون WebSocket را می‌گیرد و بایت‌ها را این‌جا می‌ریزد.
    tcp_port: int | None = None

    # سیاست‌های لایهٔ هسته
    sniffing: dict | None = field(default_factory=lambda: dict(SNIFFING_DEFAULT))
    anti_bittorrent: bool = True
    block_private: bool = True
    block_domestic: bool = False
    private_cidrs: list = field(default_factory=lambda: list(PRIVATE_CIDRS))

    # تنظیمات انتقال
    tcp_congestion: str = "bbr"      # "" = دست‌نزدن به کرنل
    xhttp_mode: str = "auto"         # auto | packet-up | stream-up
    loglevel: str = "warning"

    # استتار DPI (پدینگ XHTTP + early data وب‌سوکت)
    dpi_shield: bool = True
    dpi_pad: str = "100-1000"


def apply_dpi_shield(config, pad="100-1000"):
    """فیلدهای استتار را روی inbounds می‌نشاند؛ dict را در جا تغییر و برمی‌گرداند."""
    for ib in config.get("inbounds", []):
        stream = ib.get("streamSettings") or {}
        network = stream.get("network")
        if network == "ws":
            stream.setdefault("wsSettings", {})["maxEarlyData"] = 2560
        elif network == "xhttp":
            extra = stream.setdefault("xhttpSettings", {}).setdefault("extra", {})
            extra["xPaddingBytes"] = pad
            extra["scMaxEachPostBytes"] = "1000000"
    return config


def _inbound(tag, port, spec, stream):
    """یک inbound VLESS با sniffing و تنظیمات انتقال مشترک."""
    ib = {
        "tag": tag,
        "port": port,
        "listen": "127.0.0.1",
        "protocol": "vless",
        "settings": {"clients": spec.clients, "decryption": "none"},
        "streamSettings": {
            "security": "none",
            # nginx محلی است؛ بدون این، Xray هدر X-Forwarded-For را نادیده
            # می‌گیرد و IP واقعی کاربر در آمار/لاگ ثبت نمی‌شود
            "sockopt": {"trustedXForwardedFor": ["127.0.0.1"]},
            **stream,
        },
    }
    if spec.sniffing:
        ib["sniffing"] = dict(spec.sniffing)
    return ib


def build(spec):
    """کانفیگ کامل Xray را از روی `CoreSpec` می‌سازد و برمی‌گرداند."""
    outbound_sockopt = {
        "tcpFastOpen": True,
        "tcpNoDelay": True,
        "tcpKeepAliveInterval": 15,
        "tcpUserTimeout": 10000,
    }
    if spec.tcp_congestion:
        outbound_sockopt["tcpCongestion"] = spec.tcp_congestion

    rules = [{"type": "field", "inboundTag": ["api"], "outboundTag": "api"}]
    if spec.anti_bittorrent:
        # با sniffing، پروتکل واقعی تشخیص داده می‌شود
        rules.append({"type": "field", "protocol": ["bittorrent"], "outboundTag": "blocked"})
    if spec.block_private:
        rules.append({"type": "field", "ip": list(spec.private_cidrs), "outboundTag": "blocked"})
    if spec.block_domestic:
        rules.append({"type": "field", "domain": ["domain:ir"], "outboundTag": "blocked"})

    config = {
        "log": {"loglevel": spec.loglevel},
        "stats": {},
        "api": {
            "tag": "api",
            # HandlerService: افزودن/حذف کاربر از راه API → قطع فوری یک کاربر
            # بدون ری‌استارت کل هسته
            "services": ["StatsService", "HandlerService"],
        },
        "policy": {
            "levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True}},
            "system": {"statsInboundUplink": True, "statsInboundDownlink": True},
        },
        "inbounds": [
            {
                "tag": "api",
                "port": spec.api_port,
                "listen": "127.0.0.1",
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1"},
            },
            _inbound("vless-in", spec.xray_port, spec, {
                "network": "ws",
                "wsSettings": {"path": spec.vless_path},
            }),
            _inbound("vless-xhttp-in", spec.xhttp_port, spec, {
                "network": "xhttp",
                "xhttpSettings": {"path": spec.xhttp_path, "mode": spec.xhttp_mode},
            }),
            # فقط وقتی رله فعال است؛ مصرف‌کننده‌اش relay.py است، نه nginx
            *([_inbound("vless-tcp-in", spec.tcp_port, spec, {"network": "tcp"})]
              if spec.tcp_port else []),
        ],
        "outbounds": [
            {
                "protocol": "freedom",
                "tag": "direct",
                # سوکت خروجی: BBR + Fast Open + keepalive (تأخیر کمتر روی مسیرهای پرتلفات)
                "streamSettings": {"sockopt": outbound_sockopt},
            },
            # مقصد مسدودها (تورنت/شبکهٔ داخلی/سایت‌های داخلی)
            {"protocol": "blackhole", "tag": "blocked"},
        ],
        "routing": {"domainStrategy": "AsIs", "rules": rules},
    }

    if spec.dpi_shield:
        apply_dpi_shield(config, spec.dpi_pad)
    return config


def clients_from_users(users, is_active, fallback_id):
    """فهرست کلاینت‌های Xray از کاربران پنل.

    فقط کاربران واقعاً فعال داخل کانفیگ می‌روند؛ اگر هیچ‌کس فعال نبود یک کلاینت
    ساختگی می‌ماند تا inbound بدون کلاینت (و در نتیجه کانفیگ نامعتبر) نشود.
    """
    clients = [{"id": u["uuid"], "email": u["name"], "level": 0}
               for u in users if is_active(u)[0]]
    if not clients:
        clients = [{"id": fallback_id, "email": "default_user", "level": 0}]
    return clients
