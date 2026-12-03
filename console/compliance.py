"""سیاست و انطباق: بررسی دوره‌ای، اصلاح خودکار/دستی و گزارش کلاینت‌های ناسازگار.

هر سیاست = قالب + پارامتر + هدف‌ها + فاصله‌ی بررسی + (اختیاری) اصلاح خودکار.
tick() هر دور زمان‌بند: برای هر سیاست، کلاینت‌های *آنلاینی* که نتیجه‌شان قدیمی/ناموجود است
بررسی می‌شوند (کلاینت آفلاین بعداً که آنلاین شد خودبه‌خود نوبتش می‌رسد). اگر enforce روشن باشد،
کلاینت ناسازگار اصلاح می‌شود (حداکثر MAX_FIX_ATTEMPTS بار، با فاصله‌ی FIX_COOLDOWN_MIN دقیقه).
"""
import json
import threading
import time
from datetime import datetime, timedelta

from . import database as db, executor, scheduler, tasks_library
from .compliance_templates import BY_ID, TEMPLATES

MAX_FIX_ATTEMPTS = 5
FIX_COOLDOWN_MIN = 60
INFLIGHT_SEC = 900          # تا ۱۵ دقیقه یک بررسی در حال اجرا حساب می‌شود (تکراری نفرست)
_inflight = {}
_lock = threading.Lock()


def public_templates():
    return [dict(id=t["id"], name=t["name"], cat=t["cat"], desc=t["desc"], fixable=t["fixable"],
                 reboot=t["reboot"], params=t["params"]) for t in TEMPLATES]


# ---------- اسکریپت ----------
def build_script(tpl, params, with_fix=False):
    """اسکریپت کامل: [fix] + check + چاپ JSON نتیجه. پارامترها اعتبارسنجی می‌شوند (ValueError)."""
    body = (tpl["fix"] + "\n" if with_fix and tpl["fix"].strip() else "") + tpl["check"]
    pseudo = dict(shell="powershell", cmd=body, params=tpl["params"])
    body = tasks_library.render_command(pseudo, params)
    return ("$ErrorActionPreference='SilentlyContinue'; $ProgressPreference='SilentlyContinue'\n" + body +
            "\n[pscustomobject]@{ ok=[bool]$ok; detail=\"$detail\" } | ConvertTo-Json -Compress\n")


def parse_result(output):
    """آخرین خط JSON حاوی ok را برمی‌گرداند (ok, detail) یا ValueError."""
    for line in reversed((output or "").lstrip("\ufeff").strip().splitlines()):
        line = line.strip()
        if line.startswith("{") and '"ok"' in line:
            d = json.loads(line)
            return bool(d.get("ok")), str(d.get("detail") or "")
    raise ValueError("خروجی بررسی قابل‌فهم نیست")


# ---------- مدل ----------
def _row(r):
    d = dict(r)
    for k, default in (("params", {}), ("targets", {})):
        try:
            d[k] = json.loads(d.get(k) or json.dumps(default))
        except ValueError:
            d[k] = default
    d["enforce"], d["enabled"] = bool(d["enforce"]), bool(d["enabled"])
    return d


def get(pid):
    r = db.thread_query("SELECT * FROM policies WHERE id=?", (pid,))
    return _row(r[0]) if r else None


def validate(data):
    name = str(data.get("name") or "").strip()
    tpl = BY_ID.get(data.get("template"))
    if not name or len(name) > 100:
        raise ValueError("نام سیاست الزامی است")
    if not tpl:
        raise ValueError("قالب سیاست نامعتبر است")
    params = data.get("params") if isinstance(data.get("params"), dict) else {}
    params = {p["key"]: params.get(p["key"], p["default"]) for p in tpl["params"]}
    build_script(tpl, params)                       # اعتبارسنجی پارامترها
    t = executor.parse_spec(data.get("targets"))
    t = {"all": bool(t.get("all")), "groups": [str(g) for g in t.get("groups") or []],
         "hosts": [str(h).strip().lower() for h in t.get("hosts") or []]}
    if not (t["all"] or t["groups"] or t["hosts"]):
        raise ValueError("حداقل یک هدف (همه، گروه یا کلاینت) انتخاب کنید")
    try:
        interval = int(data.get("interval_min") if data.get("interval_min") not in (None, "") else 360)
    except (TypeError, ValueError):
        raise ValueError("فاصله‌ی بررسی نامعتبر است")
    if interval != 0 and not 15 <= interval <= 10080:
        raise ValueError("فاصله‌ی بررسی باید ۰ (فقط دستی) یا بین ۱۵ دقیقه تا ۷ روز باشد")
    enforce = bool(data.get("enforce"))
    if enforce and not tpl["fixable"]:
        raise ValueError("این قالب اصلاح خودکار ندارد (فقط بررسی)")
    return dict(name=name, template=tpl["id"], params=params, targets=t, interval_min=interval, enforce=enforce)


def save(data, user, pid=None):
    p = validate(data)
    vals = (p["name"], p["template"], json.dumps(p["params"], ensure_ascii=False),
            json.dumps(p["targets"], ensure_ascii=False), int(p["enforce"]), p["interval_min"],
            1 if data.get("enabled", True) else 0)
    if pid:
        if not get(pid):
            raise ValueError("سیاست پیدا نشد")
        db.thread_execute("UPDATE policies SET name=?,template=?,params=?,targets=?,enforce=?,interval_min=?,"
                          "enabled=? WHERE id=?", vals + (pid,))
        return pid
    return db.thread_execute(
        "INSERT INTO policies(name,template,params,targets,enforce,interval_min,enabled,created_by,created_at) "
        "VALUES(?,?,?,?,?,?,?,?,?)", vals + (user, db.now()))


def delete(pid):
    db.thread_execute("DELETE FROM policies WHERE id=?", (pid,))
    db.thread_execute("DELETE FROM policy_results WHERE policy_id=?", (pid,))


# ---------- ثبت نتیجه ----------
def ingest(pid, host, res, fixed=False):
    now = db.now()
    with _lock:
        _inflight.pop((pid, host), None)
    try:
        if not res.get("ok"):
            raise ValueError("اجرا ناموفق: " + (res.get("error") or res.get("diag") or "")[:150])
        ok, detail = parse_result(res["output"])
    except ValueError as e:
        _upsert(pid, host, None, str(e), now)
        return res
    _upsert(pid, host, 1 if ok else 0, detail, now, fixed=fixed)
    return dict(res, output=("✅ سازگار: " if ok else "❌ ناسازگار: ") + detail)


def _upsert(pid, host, compliant, detail, now, fixed=False):
    """ثبت اتمی نتیجه (دو اجرای هم‌زمان روی یک کلاینت شمارنده‌ی تلاش را گم نمی‌کنند)."""
    db.thread_execute("INSERT OR IGNORE INTO policy_results(policy_id,hostname,checked_at) VALUES(?,?,?)",
                      (pid, host, now))
    if fixed:
        db.thread_execute(
            "UPDATE policy_results SET compliant=?, detail=?, checked_at=?, fix_attempts=fix_attempts+1, "
            "last_fix_at=?, fixed_at=CASE WHEN ?=1 THEN ? ELSE fixed_at END WHERE policy_id=? AND hostname=?",
            (compliant, detail[:500], now, now, compliant, now, pid, host))
    else:
        db.thread_execute(
            "UPDATE policy_results SET compliant=?, detail=?, checked_at=?, "
            "fix_attempts=CASE WHEN ?=1 THEN 0 ELSE fix_attempts END WHERE policy_id=? AND hostname=?",
            (compliant, detail[:500], now, compliant, pid, host))


# ---------- اجرا ----------
def run(pid, action, hosts, user="scheduler"):
    """action = check | fix. شناسه‌ی اجرا را برمی‌گرداند."""
    pol = get(pid)
    if not pol:
        raise ValueError("سیاست پیدا نشد")
    now = time.time()
    with _lock:
        for h in hosts:
            _inflight[(pid, h)] = now
    label = ("[سیاست/اصلاح] " if action == "fix" else "[سیاست/بررسی] ") + pol["name"]
    return scheduler.dispatch("policy", str(pid), {"action": action}, hosts, user, label)


def _inflight_now(pid, host):
    with _lock:
        t = _inflight.get((pid, host))
        if t and time.time() - t > INFLIGHT_SEC:
            _inflight.pop((pid, host), None)
            return False
        return t is not None


def tick(now):
    status = executor.host_status()
    for r in db.thread_query("SELECT * FROM policies WHERE enabled=1 AND interval_min>0"):
        pol = _row(r)
        hosts = [h for h in executor.resolve_targets(pol["targets"]) if status.get(h) == "online"]
        res = {x["hostname"]: x for x in db.thread_query(
            "SELECT * FROM policy_results WHERE policy_id=?", (pol["id"],))}
        limit = (now - timedelta(minutes=pol["interval_min"])).strftime(scheduler.FMT)
        due = [h for h in hosts if not _inflight_now(pol["id"], h)
               and (h not in res or (res[h]["checked_at"] or "") < limit)]
        if due:
            try:
                run(pol["id"], "check", due)
            except ValueError:
                pass
        if pol["enforce"]:
            cool = (now - timedelta(minutes=FIX_COOLDOWN_MIN)).strftime(scheduler.FMT)
            fixable = [h for h in hosts if h in res and res[h]["compliant"] == 0
                       and not _inflight_now(pol["id"], h)
                       and res[h]["fix_attempts"] < MAX_FIX_ATTEMPTS
                       and (res[h]["last_fix_at"] or "") < cool]
            if fixable:
                try:
                    run(pol["id"], "fix", fixable)
                except ValueError:
                    pass


# ---------- گزارش ----------
def summary():
    status = executor.host_status()
    out = []
    for r in db.thread_query("SELECT * FROM policies ORDER BY id DESC"):
        pol = _row(r)
        hosts = executor.resolve_targets(pol["targets"])
        res = {x["hostname"]: x for x in db.thread_query(
            "SELECT hostname,compliant,checked_at FROM policy_results WHERE policy_id=?", (pol["id"],))}
        ok = sum(1 for h in hosts if h in res and res[h]["compliant"] == 1)
        bad = sum(1 for h in hosts if h in res and res[h]["compliant"] == 0)
        tpl = BY_ID.get(pol["template"], {})
        out.append(dict(pol, template_name=tpl.get("name", pol["template"]), fixable=tpl.get("fixable", False),
                        total=len(hosts), compliant=ok, noncompliant=bad, unknown=len(hosts) - ok - bad,
                        online=sum(1 for h in hosts if status.get(h) == "online")))
    return out


def results(pid):
    pol = get(pid)
    if not pol:
        return None
    status = executor.host_status()
    res = {x["hostname"]: x for x in db.thread_query("SELECT * FROM policy_results WHERE policy_id=?", (pid,))}
    rows = []
    for h in executor.resolve_targets(pol["targets"]):
        x = res.get(h)
        rows.append(dict(hostname=h, online=status.get(h) == "online",
                         compliant=None if not x else x["compliant"],
                         state="نامشخص" if (not x or x["compliant"] is None) else ("سازگار" if x["compliant"] else "ناسازگار"),
                         detail=x["detail"] if x else "هنوز بررسی نشده", checked_at=x["checked_at"] if x else "",
                         fixed_at=x["fixed_at"] if x else "", fix_attempts=x["fix_attempts"] if x else 0))
    rows.sort(key=lambda r: ({0: 0, None: 1, 1: 2}[r["compliant"]], r["hostname"]))
    return pol, rows


def noncompliant_hosts(pid):
    return [r["hostname"] for r in db.thread_query(
        "SELECT hostname FROM policy_results WHERE policy_id=? AND compliant=0", (pid,))]


RESULT_COLUMNS = [("hostname", "کلاینت"), ("state", "وضعیت"), ("detail", "جزئیات"), ("checked_at", "آخرین بررسی"),
                  ("fixed_at", "آخرین اصلاح موفق"), ("fix_attempts", "تعداد تلاش اصلاح")]


def _build(ref, params):
    pol = get(int(ref)) if str(ref).isdigit() else None
    if not pol:
        raise ValueError("سیاست پیدا نشد")
    tpl = BY_ID[pol["template"]]
    fix = (params or {}).get("action") == "fix"
    if fix and not tpl["fixable"]:
        raise ValueError("این سیاست اصلاح خودکار ندارد")
    pid = pol["id"]
    return dict(task_name="سیاست: " + pol["name"], shell="powershell",
                command=build_script(tpl, pol["params"], with_fix=fix), timeout=120,
                post=lambda host, res: ingest(pid, host, res, fixed=fix))


scheduler.register("policy", _build)
