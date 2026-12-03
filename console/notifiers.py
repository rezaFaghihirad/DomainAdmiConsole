"""کانال‌های اعلان: تماس تلفن VoIP (Asterisk AMI) و وب‌هوک (برای بله/تلگرام/ntfy/n8n و…).

تماس VoIP: با پروتکل AMI یک Originate به شماره(های) تنظیم‌شده ساخته می‌شود و تماس وارد
dialplan شما (context/exten قابل تنظیم) می‌شود؛ متن هشدار با متغیرهای کانال به آن می‌رسد:
  ALERT_TEXT (فارسی)، ALERT_TEXT_EN (انگلیسی، مناسب TTS)، ALERT_COUNT، ALERT_KIND.
نمونه‌ی dialplan در README است. هیچ پکیج اضافه‌ای لازم نیست (socket/urllib استاندارد).
"""
import json
import re
import socket
import ssl
import time
import urllib.request

from . import database as db

DEFAULT_VOIP = dict(enabled=False, host="", port=5038, user="", secret="", channel_tpl="PJSIP/{number}",
                    numbers=[], context="dcc-alert", exten="s", priority=1, ring_timeout=30,
                    caller_id="DCC Alert", mode="all", max_per_hour=6)
DEFAULT_WEBHOOK = dict(enabled=False, url="", verify_tls=True, auth_header="")
MASK = "••••••"


# ---------- تنظیمات ----------
def get_setting(key, default):
    r = db.thread_query("SELECT value FROM settings WHERE key=?", (key,))
    try:
        v = json.loads(r[0]["value"]) if r else {}
    except ValueError:
        v = {}
    out = dict(default)
    out.update(v if isinstance(v, dict) else {})
    return out


def set_setting(key, value):
    db.thread_execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",
                      (key, json.dumps(value, ensure_ascii=False)))


def public_settings():
    """تنظیمات برای نمایش: رمزها ماسک می‌شوند."""
    v, w = get_setting("voip", DEFAULT_VOIP), get_setting("webhook", DEFAULT_WEBHOOK)
    if v["secret"]:
        v["secret"] = MASK
    if w["auth_header"]:
        w["auth_header"] = MASK
    return dict(voip=v, webhook=w)


def save_settings(data):
    """ورودی ویرایشگر → ذخیره؛ مقدار ماسک‌شده یعنی «رمز قبلی بماند»."""
    old_v, old_w = get_setting("voip", DEFAULT_VOIP), get_setting("webhook", DEFAULT_WEBHOOK)
    v, w = dict(DEFAULT_VOIP), dict(DEFAULT_WEBHOOK)
    iv, iw = data.get("voip") or {}, data.get("webhook") or {}
    v["enabled"] = bool(iv.get("enabled"))
    v["host"] = str(iv.get("host") or "").strip()
    v["user"] = str(iv.get("user") or "").strip()
    v["secret"] = old_v["secret"] if iv.get("secret") in (MASK, None) else str(iv.get("secret"))
    for k in ("channel_tpl", "context", "exten", "caller_id"):
        v[k] = str(iv.get(k) or DEFAULT_VOIP[k]).strip()
    for k, lo, hi in (("port", 1, 65535), ("priority", 1, 99), ("ring_timeout", 5, 120), ("max_per_hour", 1, 60)):
        try:
            v[k] = max(lo, min(hi, int(iv.get(k) or DEFAULT_VOIP[k])))
        except (TypeError, ValueError):
            raise ValueError(f"مقدار «{k}» نامعتبر است")
    v["mode"] = "first" if iv.get("mode") == "first" else "all"
    nums = iv.get("numbers") or []
    if isinstance(nums, str):
        nums = re.split(r"[\s,;،]+", nums)
    v["numbers"] = [n.strip() for n in nums if n.strip()]
    for n in v["numbers"]:
        if not re.fullmatch(r"[0-9*#+]{1,32}", n):
            raise ValueError(f"شماره‌ی «{n}» نامعتبر است (فقط ارقام و * # +)")
    if "{number}" not in v["channel_tpl"]:
        raise ValueError("الگوی کانال باید شامل {number} باشد (مثال: PJSIP/{number} یا Local/{number}@from-internal)")
    if not re.fullmatch(r"[\w./@{}:\-]+", v["channel_tpl"]) or not re.fullmatch(r"[\w\-]+", v["context"]) \
            or not re.fullmatch(r"[\w\-*#+]+", v["exten"]):
        raise ValueError("کاراکتر غیرمجاز در الگوی کانال/context/exten")
    if v["enabled"] and not (v["host"] and v["user"] and v["numbers"]):
        raise ValueError("برای فعال‌سازی تماس: آدرس AMI، نام کاربری و حداقل یک شماره لازم است")
    w["enabled"] = bool(iw.get("enabled"))
    w["url"] = str(iw.get("url") or "").strip()
    w["verify_tls"] = bool(iw.get("verify_tls", True))
    w["auth_header"] = old_w["auth_header"] if iw.get("auth_header") in (MASK, None) else str(iw.get("auth_header")).strip()
    if w["enabled"] and not re.match(r"https?://", w["url"]):
        raise ValueError("آدرس وب‌هوک باید با http:// یا https:// شروع شود")
    set_setting("voip", v)
    set_setting("webhook", w)


# ---------- AMI ----------
class AMIError(Exception):
    pass


def _read_block(f):
    """یک پیام AMI (تا خط خالی) را به dict هدرها تبدیل می‌کند."""
    hdr = {}
    while True:
        line = f.readline()
        if not line:
            raise AMIError("اتصال AMI بسته شد")
        line = line.decode("utf-8", "replace").rstrip("\r\n")
        if line == "":
            if hdr:
                return hdr
            continue
        k, _, v = line.partition(":")
        hdr[k.strip().lower()] = v.strip()


def _clean(v):
    return re.sub(r"[\r\n]+", " ", str(v))[:300]


def ami_originate(cfg, number, variables, timeout=8):
    """یک تماس خروجی به number می‌سازد. در شکست AMIError/OSError."""
    s = socket.create_connection((cfg["host"], int(cfg["port"])), timeout=timeout)
    s.settimeout(timeout)
    f = s.makefile("rb")
    try:
        f.readline()                                   # بنر: Asterisk Call Manager/x.y
        s.sendall(f"Action: Login\r\nUsername: {_clean(cfg['user'])}\r\nSecret: {_clean(cfg['secret'])}\r\n"
                  f"Events: off\r\n\r\n".encode())
        r = _read_block(f)
        if r.get("response", "").lower() != "success":
            raise AMIError("ورود AMI ناموفق: " + r.get("message", "نام کاربری/رمز اشتباه است"))
        lines = ["Action: Originate",
                 "Channel: " + cfg["channel_tpl"].replace("{number}", number),
                 f"Context: {cfg['context']}", f"Exten: {cfg['exten']}", f"Priority: {cfg['priority']}",
                 f"Timeout: {int(cfg['ring_timeout']) * 1000}",
                 f'CallerID: "{_clean(cfg["caller_id"]).replace(chr(34), "")}" <{number}>', "Async: true"]
        lines += [f"Variable: {k}={_clean(v)}" for k, v in variables.items()]
        s.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("utf-8"))
        r = _read_block(f)
        if r.get("response", "").lower() != "success":
            raise AMIError("Originate رد شد: " + r.get("message", "نامشخص"))
        try:
            s.sendall(b"Action: Logoff\r\n\r\n")
        except OSError:
            pass
        return r.get("message", "ok")
    finally:
        try:
            f.close()
        finally:
            s.close()


def _calls_last_hour():
    since = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(time.time() - 3600))
    return db.thread_query("SELECT COUNT(*) AS n FROM notify_log WHERE channel='voip' AND ok=1 AND at>=?",
                           (since,))[0]["n"]


def send_voip(text_fa, text_en, count=1, kind="alert", force=False):
    """به هر شماره یک تماس می‌سازد. سقف max_per_hour روی «تماس‌های واقعی» اعمال می‌شود (نه پیام‌ها)."""
    cfg = get_setting("voip", DEFAULT_VOIP)
    if not cfg["enabled"] and not force:
        return None
    if not (cfg["host"] and cfg["numbers"]):
        return _log("voip", False, text_en, "تنظیمات تماس کامل نیست")
    numbers = cfg["numbers"][:1] if cfg["mode"] == "first" else cfg["numbers"]
    ok_all, notes = True, []
    for n in numbers:
        if not force and _calls_last_hour() >= int(cfg["max_per_hour"]):
            ok_all = False
            notes.append(f"{n}: رد شد — سقف {cfg['max_per_hour']} تماس در ساعت پر شده")
            _log("voip", False, text_en, f"{n}: سقف {cfg['max_per_hour']} تماس در ساعت پر شده؛ تماس برقرار نشد")
            continue
        try:
            msg = ami_originate(cfg, n, dict(ALERT_TEXT=text_fa, ALERT_TEXT_EN=text_en, ALERT_COUNT=count,
                                              ALERT_KIND=kind))
            notes.append(f"{n}: {msg}")
            _log("voip", True, text_en, f"{n}: {msg}")
        except (AMIError, OSError) as e:
            ok_all = False
            notes.append(f"{n}: خطا — {e}")
            _log("voip", False, text_en, f"{n}: خطا — {e}")
    return dict(channel="voip", ok=ok_all, detail="؛ ".join(notes))


# ---------- وب‌هوک ----------
def send_webhook(payload, force=False):
    cfg = get_setting("webhook", DEFAULT_WEBHOOK)
    if not cfg["enabled"] and not force:
        return None
    if not cfg["url"]:
        return _log("webhook", False, payload.get("text_en", ""), "آدرس وب‌هوک تنظیم نشده")
    req = urllib.request.Request(cfg["url"], data=json.dumps(payload, ensure_ascii=False).encode("utf-8"),
                                 method="POST", headers={"Content-Type": "application/json; charset=utf-8"})
    if cfg["auth_header"]:
        name, _, val = cfg["auth_header"].partition(":")
        if val:
            req.add_header(name.strip(), val.strip())
    ctx = None
    if cfg["url"].startswith("https") and not cfg["verify_tls"]:
        ctx = ssl._create_unverified_context()
    try:
        with urllib.request.urlopen(req, timeout=10, context=ctx) as r:
            return _log("webhook", 200 <= r.status < 300, payload.get("text_en", ""), f"HTTP {r.status}")
    except Exception as e:
        return _log("webhook", False, payload.get("text_en", ""), str(e)[:300])


def _log(channel, ok, summary, detail):
    db.thread_execute("INSERT INTO notify_log(at,channel,ok,summary,detail) VALUES(?,?,?,?,?)",
                      (db.now(), channel, int(ok), summary[:300], detail[:1000]))
    return dict(channel=channel, ok=bool(ok), detail=detail)


def notify(channels, text_fa, text_en, hosts, kind, count=None, severity="warning", force=False):
    """پیام را به کانال‌های انتخاب‌شده می‌فرستد؛ فهرست نتیجه‌ی هر کانال را برمی‌گرداند."""
    out = []
    count = len(hosts) if count is None else count
    if "voip" in channels:
        r = send_voip(text_fa, text_en, count, kind, force=force)
        if r:
            out.append(r)
    if "webhook" in channels:
        r = send_webhook(dict(title="DCC Alert", text=text_fa, text_en=text_en, kind=kind, severity=severity,
                              hosts=hosts[:100], count=count, time=db.now()), force=force)
        if r:
            out.append(r)
    return out


def recent_log(limit=50):
    return [dict(r) for r in db.thread_query("SELECT * FROM notify_log ORDER BY id DESC LIMIT ?", (limit,))]
