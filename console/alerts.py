"""هشدارها: ارزیابی قانون‌ها، رویدادهای باز/بسته و اعلان گروهی (VoIP / وب‌هوک).

evaluate(now) هر دور زمان‌بند صدا زده می‌شود. برای هر قانون، مجموعه‌ی کلاینت‌های «متخلف» محاسبه
و با رویدادهای باز مقایسه می‌شود: تازه‌متخلف → رویداد جدید (+ اعلان)، دیگر متخلف نیست → بسته.
اعلان‌ها به ازای هر قانون در هر دور *یک پیام گروهی* است (نه یک پیام برای هر کلاینت) تا
خاموشی هم‌زمان چندین سیستم، تلفن را زیر بار تماس نبرد.
"""
import json
from datetime import datetime

from . import database as db, executor, notifiers
from .scheduler import FMT, parse_dt

TYPES = {
    "offline": dict(label="کلاینت آفلاین", unit="دقیقه", en="offline", default=15),
    "disk_free": dict(label="فضای آزاد C: کم", unit="درصد", en="low disk space on C:", default=10),
    "av_off": dict(label="آنتی‌ویروس خاموش/نامشخص", unit="", en="antivirus off", default=0),
    "ram_free": dict(label="RAM آزاد کم", unit="درصد", en="low free memory", default=8),
    "uptime": dict(label="ری‌استارت‌نشده بیش از N روز", unit="روز", en="reboot overdue", default=30),
    "noncompliant": dict(label="ناسازگار با سیاست", unit="", en="policy violation", default=0),
}
HYSTERESIS = 2          # برای disk_free/ram_free: بعد از رفع، ۲٪ بالاتر از آستانه بسته می‌شود (ضدنوسان)
MAX_NAMES = 8


# ---------- قانون‌ها ----------
def _rule(r):
    d = dict(r)
    for k, default in (("targets", {}), ("channels", [])):
        try:
            d[k] = json.loads(d.get(k) or json.dumps(default))
        except ValueError:
            d[k] = default
    d["enabled"], d["notify_resolved"] = bool(d["enabled"]), bool(d["notify_resolved"])
    return d


def list_rules():
    out = []
    for r in db.thread_query("SELECT * FROM alert_rules ORDER BY id"):
        d = _rule(r)
        d["open"] = db.thread_query("SELECT COUNT(*) AS n FROM alert_events WHERE rule_id=? AND state='open'",
                                    (d["id"],))[0]["n"]
        d["type_label"] = TYPES.get(d["type"], {}).get("label", d["type"])
        out.append(d)
    return out


def validate(data):
    name = str(data.get("name") or "").strip()
    typ = data.get("type")
    if not name or len(name) > 100:
        raise ValueError("نام قانون الزامی است")
    if typ not in TYPES:
        raise ValueError("نوع قانون نامعتبر است")
    try:
        thr = float(data.get("threshold") if data.get("threshold") not in (None, "") else TYPES[typ]["default"])
    except (TypeError, ValueError):
        raise ValueError("آستانه باید عدد باشد")
    if thr < 0:
        raise ValueError("آستانه نمی‌تواند منفی باشد")
    t = executor.parse_spec(data.get("targets"))
    t = {"all": bool(t.get("all")) or not (t.get("groups") or t.get("hosts")),
         "groups": [str(g) for g in t.get("groups") or []],
         "hosts": [str(h).strip().lower() for h in t.get("hosts") or []]}
    ch = [c for c in (data.get("channels") or []) if c in ("ui", "voip", "webhook")] or ["ui"]
    try:
        rep = max(0, min(10080, int(data.get("repeat_min") or 0)))
    except (TypeError, ValueError):
        raise ValueError("فاصله‌ی تکرار نامعتبر است")
    return dict(name=name, type=typ, threshold=thr, targets=t, channels=ch, repeat_min=rep,
                notify_resolved=bool(data.get("notify_resolved")))


def save_rule(data, rid=None):
    r = validate(data)
    vals = (r["name"], r["type"], r["threshold"], json.dumps(r["targets"], ensure_ascii=False),
            json.dumps(r["channels"]), r["repeat_min"], int(r["notify_resolved"]),
            1 if data.get("enabled", True) else 0)
    if rid:
        if not db.thread_query("SELECT 1 FROM alert_rules WHERE id=?", (rid,)):
            raise ValueError("قانون پیدا نشد")
        db.thread_execute("UPDATE alert_rules SET name=?,type=?,threshold=?,targets=?,channels=?,repeat_min=?,"
                          "notify_resolved=?,enabled=? WHERE id=?", vals + (rid,))
        return rid
    return db.thread_execute(
        "INSERT INTO alert_rules(name,type,threshold,targets,channels,repeat_min,notify_resolved,enabled,created_at)"
        " VALUES(?,?,?,?,?,?,?,?,?)", vals + (db.now(),))


def delete_rule(rid):
    db.thread_execute("DELETE FROM alert_rules WHERE id=?", (rid,))
    db.thread_execute("DELETE FROM alert_events WHERE rule_id=?", (rid,))


def defaults_seed():
    """مجموعه‌ی پیشنهادی قانون‌ها (فقط وقتی هیچ قانونی نیست)؛ تعداد ساخته‌شده را برمی‌گرداند."""
    if db.thread_query("SELECT 1 FROM alert_rules LIMIT 1"):
        return 0
    for name, typ, thr in (("کلاینت آفلاین بیش از ۳۰ دقیقه", "offline", 30), ("فضای C: کمتر از ۱۰٪", "disk_free", 10),
                           ("آنتی‌ویروس خاموش", "av_off", 0)):
        save_rule(dict(name=name, type=typ, threshold=thr, channels=["ui"], targets={"all": True}))
    return 3


# ---------- محاسبه‌ی تخلف ----------
def _pct(a, b):
    try:
        return 100.0 * float(a) / float(b) if b and float(b) > 0 else None
    except (TypeError, ValueError):
        return None


def _parse_any(s):
    s = str(s or "").strip()
    for f in (FMT, "%Y-%m-%d %H:%M", "%Y/%m/%d %H:%M:%S", "%m/%d/%Y %H:%M:%S"):
        try:
            return datetime.strptime(s, f)
        except ValueError:
            pass
    return parse_dt(s)


def violations(rule, clients, now, open_hosts=frozenset()):
    """dict(hostname -> پیام) برای کلاینت‌های متخلف این قانون."""
    typ, thr, out = rule["type"], float(rule["threshold"]), {}
    if typ == "noncompliant":
        rows = db.thread_query(
            "SELECT r.hostname, p.name FROM policy_results r JOIN policies p ON p.id=r.policy_id "
            "WHERE r.compliant=0 AND p.enabled=1")
        by = {}
        for r in rows:
            if r["hostname"] in clients:
                by.setdefault(r["hostname"], []).append(r["name"])
        for h, names in by.items():
            out[h] = "ناسازگار با: " + "، ".join(names[:3]) + (f" و {len(names) - 3} مورد دیگر" if len(names) > 3 else "")
        return out
    for h, c in clients.items():
        online = c["status"] == "online"
        hyst = HYSTERESIS if h in open_hosts else 0
        if typ == "offline":
            seen = _parse_any(c["last_seen"])
            if c["status"] == "offline" and seen:        # هرگز آنلاین‌ندیده‌شده‌ها هشدار نمی‌دهند
                mins = int((now - seen).total_seconds() // 60)
                if mins >= thr:
                    out[h] = f"آفلاین از {c['last_seen']} ({mins} دقیقه)"
        elif not online:
            continue
        elif typ == "disk_free":
            p = _pct(c["disk_c_free"], c["disk_c_total"])
            if p is not None and p < thr + hyst:
                out[h] = f"فضای آزاد C: {p:.0f}٪"
        elif typ == "ram_free":
            p = _pct(c["ram_free"], c["ram_total"])
            if p is not None and p < thr + hyst:
                out[h] = f"RAM آزاد {p:.0f}٪"
        elif typ == "av_off":
            av = c["av_name"] or ""
            if not av or "(غیرفعال)" in av:
                out[h] = "آنتی‌ویروس: " + (av or "شناسایی نشد")
        elif typ == "uptime":
            b = _parse_any(c["boot_time"])
            if b and (now - b).days >= thr:
                out[h] = f"{(now - b).days} روز از آخرین بوت"
    return out


# ---------- ارزیابی و اعلان ----------
def _names(hosts):
    hs = sorted(hosts)
    s = ", ".join(hs[:MAX_NAMES])
    return s + (f" (+{len(hs) - MAX_NAMES})" if len(hs) > MAX_NAMES else "")


def evaluate(now=None):
    now = now or datetime.now()
    stamp = now.strftime(FMT)
    clients = {r["hostname"]: dict(r) for r in db.thread_query("SELECT * FROM clients")}
    for r in db.thread_query("SELECT * FROM alert_rules WHERE enabled=1"):
        rule = _rule(r)
        scope = set(executor.resolve_targets(rule["targets"]))
        opens = {e["hostname"]: dict(e) for e in db.thread_query(
            "SELECT * FROM alert_events WHERE rule_id=? AND state='open'", (rule["id"],))}
        viol = violations(rule, {h: c for h, c in clients.items() if h in scope}, now, frozenset(opens))
        new = [h for h in viol if h not in opens]
        gone = [h for h in opens if h not in viol]
        for h in new:
            db.thread_execute("INSERT INTO alert_events(rule_id,hostname,message,opened_at) VALUES(?,?,?,?)",
                              (rule["id"], h, viol[h], stamp))
        for h in gone:
            db.thread_execute("UPDATE alert_events SET state='resolved', resolved_at=? WHERE id=?",
                              (stamp, opens[h]["id"]))
        for h, e in opens.items():
            if h in viol and e["message"] != viol[h]:
                db.thread_execute("UPDATE alert_events SET message=? WHERE id=?", (viol[h], e["id"]))

        due = list(new)
        if rule["repeat_min"] > 0:
            for h, e in opens.items():
                if h in viol and not e["acked_by"]:
                    last = _parse_any(e["last_notified"])
                    if last and (now - last).total_seconds() >= rule["repeat_min"] * 60:
                        due.append(h)
        chans = [c for c in rule["channels"] if c != "ui"]
        if due and chans:
            _send(rule, due, viol, chans, stamp)
        elif due:
            for h in new:
                db.thread_execute("UPDATE alert_events SET last_notified=? WHERE rule_id=? AND hostname=? AND state='open'",
                                  (stamp, rule["id"], h))
        if gone and rule["notify_resolved"] and chans:
            t = TYPES[rule["type"]]
            notifiers.notify(chans, f"رفع شد — {rule['name']}: {len(gone)} کلاینت — {_names(gone)}",
                             f"Resolved: {t['en']}: {len(gone)} hosts: {_names(gone)}", gone,
                             rule["type"], severity="info")


def _send(rule, hosts, viol, chans, stamp):
    t = TYPES[rule["type"]]
    fa = f"هشدار {rule['name']}: {len(hosts)} کلاینت — {_names(hosts)}"
    en = f"Alert: {t['en']}: {len(hosts)} hosts: {_names(hosts)}"
    notifiers.notify(chans, fa, en, sorted(hosts), rule["type"])
    for h in hosts:
        db.thread_execute(
            "UPDATE alert_events SET last_notified=?, notified=notified+1 WHERE rule_id=? AND hostname=? AND state='open'",
            (stamp, rule["id"], h))


# ---------- گزارش‌ها ----------
def events(state="open", limit=300):
    q = ("SELECT e.*, r.name AS rule_name, r.type AS rule_type FROM alert_events e "
         "JOIN alert_rules r ON r.id=e.rule_id WHERE e.state=? ORDER BY e.id DESC LIMIT ?")
    return [dict(r) for r in db.thread_query(q, (state, limit))]


def ack(event_id, user):
    db.thread_execute("UPDATE alert_events SET acked_by=? WHERE id=? AND state='open'", (user, event_id))


def open_count():
    return db.thread_query("SELECT COUNT(*) AS n FROM alert_events WHERE state='open'")[0]["n"]


def test_notify(channel):
    """اعلان آزمایشی (حتی اگر کانال غیرفعال باشد)."""
    return notifiers.notify([channel], "این یک هشدار آزمایشی از کنسول مدیریت است.",
                            "This is a test alert from the management console.", ["TEST-PC"], "test",
                            severity="info", force=True)
