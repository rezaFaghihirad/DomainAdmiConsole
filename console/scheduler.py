"""زمان‌بند و صف کارها (بدون ایجنت).

هر «زمان‌بندی» = یک نوع کار (kind) + مرجع (ref) + هدف‌ها + الگوی زمانی (mode):
  once       یک‌بار در زمان مشخص
  interval   هر N دقیقه (با شروع اختیاری)
  daily      هر روز ساعت HH:MM
  weekly     روزهای مشخص هفته، ساعت HH:MM
  on_online  برای هر کلاینت یک‌بار، به‌محض اینکه آنلاین دیده شد

اگر در لحظه‌ی اجرا کلاینتی آفلاین باشد: offline_policy=skip → رد می‌شود،
wait → در صف می‌ماند (تا wait_hours ساعت) و به‌محض آنلاین‌شدن اجرا می‌شود.

انواع کار (kind) با register() ثبت می‌شوند: task (کتابخانه‌ی تسک‌ها)، inventory،
policy، deploy. هر سازنده → dict(task_name, shell, command, timeout, post, limit, command_for).
"""
import json
import threading
import time
import traceback
from datetime import datetime, timedelta

import config
from . import database as db, executor

FMT = "%Y-%m-%d %H:%M:%S"
MODES = ("once", "interval", "daily", "weekly", "on_online")
BUILDERS = {}
_started = False
_start_lock = threading.Lock()


def register(kind, fn):
    BUILDERS[kind] = fn


def _load_kinds():
    """ماژول‌های دارای kind را import می‌کند تا خودشان را ثبت کنند."""
    from . import compliance, inventory, packages  # noqa: F401


# ---------- زمان ----------
def parse_dt(s):
    s = str(s or "").strip().replace("T", " ")
    for f in (FMT, "%Y-%m-%d %H:%M"):
        try:
            return datetime.strptime(s, f)
        except ValueError:
            pass
    return None


def fmt(dt):
    return dt.strftime(FMT) if dt else ""


def _hm(s):
    try:
        h, m = str(s).split(":")
        h, m = int(h), int(m)
        if 0 <= h < 24 and 0 <= m < 60:
            return h, m
    except ValueError:
        pass
    return None


def next_occurrence(after, time_of_day, weekdays=None):
    """اولین زمان بعد از `after` با ساعت HH:MM (و در صورت وجود، روز هفته؛ Mon=0)."""
    hm = _hm(time_of_day)
    if not hm:
        return None
    days = set(int(d) for d in (weekdays or range(7)))
    for d in range(0, 9):
        day = (after + timedelta(days=d)).replace(hour=hm[0], minute=hm[1], second=0, microsecond=0)
        if day > after and day.weekday() in days:
            return day
    return None


def initial_next(s, now):
    mode = s["mode"]
    if mode == "once":
        return parse_dt(s.get("run_at")) or now
    if mode == "interval":
        return parse_dt(s.get("run_at")) or now + timedelta(minutes=int(s["interval_min"]))
    if mode in ("daily", "weekly"):
        return next_occurrence(now, s["time_of_day"], s.get("weekdays") if mode == "weekly" else None)
    return None


def advance(s, now):
    """زمان اجرای بعدی بعد از یک اجرا (None = دیگر اجرا نشود)."""
    mode = s["mode"]
    if mode == "interval":
        return now + timedelta(minutes=int(s["interval_min"]))
    if mode in ("daily", "weekly"):
        return next_occurrence(now, s["time_of_day"], s.get("weekdays") if mode == "weekly" else None)
    return None


# ---------- مدل ----------
def _row(r):
    d = dict(r)
    for k, default in (("params", {}), ("targets", {}), ("weekdays", [])):
        try:
            d[k] = json.loads(d.get(k) or json.dumps(default))
        except ValueError:
            d[k] = default
    d["enabled"] = bool(d["enabled"])
    return d


def get(sid):
    rows = db.thread_query("SELECT * FROM schedules WHERE id=?", (sid,))
    return _row(rows[0]) if rows else None


def list_all():
    out = []
    for r in db.thread_query("SELECT * FROM schedules ORDER BY id DESC"):
        d = _row(r)
        d["waiting"] = db.thread_query(
            "SELECT COUNT(*) AS n FROM schedule_queue WHERE schedule_id=? AND state='waiting'", (d["id"],))[0]["n"]
        d["done_hosts"] = db.thread_query(
            "SELECT COUNT(*) AS n FROM schedule_done WHERE schedule_id=?", (d["id"],))[0]["n"]
        out.append(d)
    return out


def validate(data):
    _load_kinds()
    name = str(data.get("name") or "").strip()
    kind = data.get("kind")
    mode = data.get("mode")
    if not name or len(name) > 100:
        raise ValueError("نام زمان‌بندی الزامی است")
    if kind not in BUILDERS:
        raise ValueError("نوع کار نامعتبر است")
    if mode not in MODES:
        raise ValueError("الگوی زمانی نامعتبر است")
    ref = str(data.get("ref") or "")
    params = data.get("params") if isinstance(data.get("params"), dict) else {}
    BUILDERS[kind](ref, params)          # اعتبارسنجی مرجع/پارامترها (ValueError می‌دهد)
    t = executor.parse_spec(data.get("targets"))
    t = {"all": bool(t.get("all")), "groups": [str(g) for g in t.get("groups") or []],
         "hosts": [str(h).strip().lower() for h in t.get("hosts") or []]}
    if not (t["all"] or t["groups"] or t["hosts"]):
        raise ValueError("حداقل یک هدف (همه، گروه یا کلاینت) انتخاب کنید")
    s = dict(name=name, kind=kind, ref=ref, params=params, targets=t, mode=mode,
             run_at=str(data.get("run_at") or "").strip(), interval_min=0, time_of_day="", weekdays=[],
             offline_policy=data.get("offline_policy") if data.get("offline_policy") in ("skip", "wait") else "wait")
    try:
        s["wait_hours"] = max(1, min(720, int(data.get("wait_hours") or 72)))
    except (TypeError, ValueError):
        raise ValueError("wait_hours نامعتبر است")
    if mode == "once":
        if s["run_at"] and not parse_dt(s["run_at"]):
            raise ValueError("زمان اجرا نامعتبر است (مثال: 2026-12-01 14:30)")
    elif mode == "interval":
        try:
            s["interval_min"] = int(data.get("interval_min"))
        except (TypeError, ValueError):
            raise ValueError("بازه‌ی تکرار (دقیقه) را وارد کنید")
        if not 1 <= s["interval_min"] <= 525600:
            raise ValueError("بازه‌ی تکرار باید بین ۱ دقیقه تا ۱ سال باشد")
        if s["run_at"] and not parse_dt(s["run_at"]):
            raise ValueError("زمان شروع نامعتبر است")
    elif mode in ("daily", "weekly"):
        s["time_of_day"] = str(data.get("time_of_day") or "").strip()
        if not _hm(s["time_of_day"]):
            raise ValueError("ساعت اجرا نامعتبر است (مثال: 02:30)")
        if mode == "weekly":
            try:
                s["weekdays"] = sorted({int(d) for d in data.get("weekdays") or []})
            except (TypeError, ValueError):
                raise ValueError("روزهای هفته نامعتبر است")
            if not s["weekdays"] or any(d < 0 or d > 6 for d in s["weekdays"]):
                raise ValueError("حداقل یک روز هفته انتخاب کنید")
    return s


def save(data, user, sid=None):
    s = validate(data)
    now = datetime.now()
    nxt = initial_next(s, now)
    vals = (s["name"], s["kind"], s["ref"], json.dumps(s["params"], ensure_ascii=False),
            json.dumps(s["targets"], ensure_ascii=False), s["mode"], s["run_at"], s["interval_min"],
            s["time_of_day"], json.dumps(s["weekdays"]), s["offline_policy"], s["wait_hours"],
            1 if data.get("enabled", True) else 0, fmt(nxt))
    if sid:
        if not get(sid):
            raise ValueError("زمان‌بندی پیدا نشد")
        db.thread_execute(
            "UPDATE schedules SET name=?,kind=?,ref=?,params=?,targets=?,mode=?,run_at=?,interval_min=?,"
            "time_of_day=?,weekdays=?,offline_policy=?,wait_hours=?,enabled=?,next_run=? WHERE id=?", vals + (sid,))
        db.thread_execute("DELETE FROM schedule_done WHERE schedule_id=?", (sid,))
        return sid
    return db.thread_execute(
        "INSERT INTO schedules(name,kind,ref,params,targets,mode,run_at,interval_min,time_of_day,weekdays,"
        "offline_policy,wait_hours,enabled,next_run,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        vals + (user, db.now()))


def delete(sid):
    db.thread_execute("DELETE FROM schedules WHERE id=?", (sid,))
    db.thread_execute("DELETE FROM schedule_queue WHERE schedule_id=?", (sid,))
    db.thread_execute("DELETE FROM schedule_done WHERE schedule_id=?", (sid,))


def set_enabled(sid, enabled):
    s = get(sid)
    if not s:
        raise ValueError("زمان‌بندی پیدا نشد")
    nxt = fmt(initial_next(s, datetime.now())) if enabled and s["mode"] != "on_online" else ""
    db.thread_execute("UPDATE schedules SET enabled=?, next_run=? WHERE id=?", (1 if enabled else 0, nxt, sid))


def reset_done(sid):
    db.thread_execute("DELETE FROM schedule_done WHERE schedule_id=?", (sid,))


# ---------- اجرا ----------
def dispatch(kind, ref, params, hosts, user, label=None):
    """یک اجرای فوری از نوع kind روی hosts؛ شناسه‌ی اجرا را برمی‌گرداند."""
    _load_kinds()
    if not hosts:
        raise ValueError("هیچ کلاینتی برای اجرا نیست")
    b = BUILDERS[kind](ref, params or {})
    name = label or b["task_name"]
    return executor.start_execution(user, name, b["shell"], b["command"], hosts, timeout=b.get("timeout"),
                                    post=b.get("post"), limit=b.get("limit"), command_for=b.get("command_for"))


def fire(s, now, user="scheduler"):
    """زمان‌بندی را اجرا می‌کند: آنلاین‌ها همین حالا، آفلاین‌ها طبق offline_policy."""
    hosts = executor.resolve_targets(s["targets"])
    status = executor.host_status(hosts)
    online = [h for h in hosts if status.get(h) == "online"]
    offline = [h for h in hosts if h not in online]
    eid = None
    msg = []
    try:
        if online:
            eid = dispatch(s["kind"], s["ref"], s["params"], online, user, f"[زمان‌بندی] {s['name']}")
            msg.append(f"{len(online)} کلاینت اجرا شد")
        if offline:
            if s["offline_policy"] == "wait":
                _enqueue(s, offline, now)
                msg.append(f"{len(offline)} آفلاین → در صف")
            else:
                msg.append(f"{len(offline)} آفلاین → رد شد")
        if not hosts:
            msg.append("هدفی پیدا نشد")
    except ValueError as e:
        msg.append("خطا: " + str(e))
    db.thread_execute("UPDATE schedules SET last_run=?, last_status=?, last_execution_id=COALESCE(?, last_execution_id) "
                      "WHERE id=?", (fmt(now), "؛ ".join(msg), eid, s["id"]))
    return eid


def _enqueue(s, hosts, now):
    exp = fmt(now + timedelta(hours=int(s["wait_hours"])))
    for h in hosts:
        db.thread_execute("DELETE FROM schedule_queue WHERE schedule_id=? AND hostname=? AND state='waiting'",
                          (s["id"], h))
        db.thread_execute("INSERT INTO schedule_queue(schedule_id,hostname,queued_at,expires_at) VALUES(?,?,?,?)",
                          (s["id"], h, fmt(now), exp))


def run_now(sid, user):
    s = get(sid)
    if not s:
        raise ValueError("زمان‌بندی پیدا نشد")
    if s["mode"] == "on_online":
        reset_done(sid)
        _process_on_online(datetime.now(), only=sid)
        return None
    return fire(s, datetime.now(), user)


def fire_due_now():
    """زمان‌بندی‌های سررسیدشده را همین حالا اجرا می‌کند (برای «اجرا الان»)."""
    _load_kinds()
    _fire_due(datetime.now())


def _fire_due(now):
    rows = db.thread_query("SELECT * FROM schedules WHERE enabled=1 AND mode!='on_online' AND next_run!='' "
                           "AND next_run<=?", (fmt(now),))
    for r in rows:
        s = _row(r)
        try:
            fire(s, now)
        except Exception:
            traceback.print_exc()
        # حالت once: فقط next_run خالی می‌شود (enabled می‌ماند تا کلاینت‌های آفلاینِ در صف بعداً اجرا شوند)
        db.thread_execute("UPDATE schedules SET next_run=? WHERE id=?", (fmt(advance(s, now)), s["id"]))


def _process_queue(now):
    db.thread_execute("UPDATE schedule_queue SET state='expired' WHERE state='waiting' AND expires_at<?", (fmt(now),))
    db.thread_execute("DELETE FROM schedule_queue WHERE schedule_id NOT IN (SELECT id FROM schedules)")
    rows = db.thread_query("SELECT * FROM schedule_queue WHERE state='waiting'")
    by_sched = {}
    for r in rows:
        by_sched.setdefault(r["schedule_id"], []).append(r)
    status = executor.host_status()
    for sid, items in by_sched.items():
        s = get(sid)
        if not s or not s["enabled"]:
            continue
        ready = [i for i in items if status.get(i["hostname"]) == "online"]
        if not ready:
            continue
        try:
            eid = dispatch(s["kind"], s["ref"], s["params"], [i["hostname"] for i in ready], "scheduler",
                           f"[زمان‌بندی/صف] {s['name']}")
        except ValueError as e:
            db.thread_execute("UPDATE schedules SET last_status=? WHERE id=?", ("خطا در صف: " + str(e), sid))
            continue
        for i in ready:
            db.thread_execute("UPDATE schedule_queue SET state='dispatched', execution_id=? WHERE id=?", (eid, i["id"]))
        db.thread_execute("UPDATE schedules SET last_run=?, last_execution_id=?, last_status=? WHERE id=?",
                          (fmt(now), eid, f"{len(ready)} کلاینت از صف اجرا شد", sid))


def _process_on_online(now, only=None):
    q = "SELECT * FROM schedules WHERE enabled=1 AND mode='on_online'" + (" AND id=?" if only else "")
    status = executor.host_status()
    for r in db.thread_query(q, (only,) if only else ()):
        s = _row(r)
        done = {x["hostname"] for x in db.thread_query(
            "SELECT hostname FROM schedule_done WHERE schedule_id=?", (s["id"],))}
        todo = [h for h in executor.resolve_targets(s["targets"]) if status.get(h) == "online" and h not in done]
        if not todo:
            continue
        try:
            eid = dispatch(s["kind"], s["ref"], s["params"], todo, "scheduler", f"[آنلاین‌شدن] {s['name']}")
        except ValueError as e:
            db.thread_execute("UPDATE schedules SET last_status=? WHERE id=?", ("خطا: " + str(e), s["id"]))
            continue
        for h in todo:
            db.thread_execute("INSERT OR REPLACE INTO schedule_done(schedule_id,hostname,done_at) VALUES(?,?,?)",
                              (s["id"], h, fmt(now)))
        db.thread_execute("UPDATE schedules SET last_run=?, last_execution_id=?, last_status=? WHERE id=?",
                          (fmt(now), eid, f"{len(todo)} کلاینت (آنلاین‌شدن)", s["id"]))


# ---------- حلقه‌ی اصلی ----------
def tick(now=None):
    """یک دور کار: زمان‌بندی‌ها، صف، آنلاین‌شدن، سیاست‌ها، هشدارها (هر کدام ایزوله از خطای دیگری)."""
    _load_kinds()
    from . import alerts, compliance
    now = now or datetime.now()
    for step in (_fire_due, _process_queue, _process_on_online, compliance.tick, alerts.evaluate):
        try:
            step(now)
        except Exception:
            traceback.print_exc()


def start():
    global _started
    with _start_lock:
        if _started or not getattr(config, "SCHEDULER_ENABLED", True):
            return
        _started = True
    threading.Thread(target=_loop, name="scheduler", daemon=True).start()


def _loop():
    time.sleep(5)
    while True:
        try:
            tick()
        except Exception:
            traceback.print_exc()
        time.sleep(getattr(config, "SCHEDULER_TICK", 20))


# ---------- نوع کار: تسک کتابخانه ----------
def _build_task(ref, params):
    from . import tasks_library
    t = tasks_library.get_task(ref)
    if not t:
        raise ValueError("تسک پیدا نشد (حذف یا مخفی شده است)")
    return dict(task_name=t["name"], shell=t["shell"], command=tasks_library.render_command(t, params),
                timeout=t.get("timeout") or None)


register("task", _build_task)
