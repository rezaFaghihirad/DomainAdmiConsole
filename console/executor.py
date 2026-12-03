"""موتور مشترک اجرای دستور روی چند کلاینت.

همه‌ی مسیرهای اجرا از اینجا می‌گذرند: اجرای دستی، زمان‌بند، جمع‌آوری موجودی،
بررسی/اصلاح سیاست‌ها و نصب نرم‌افزار. هر اجرا یک ردیف در «تاریخچه» دارد.

post(host, res) -> res   (اختیاری): بعد از اتمام هر کلاینت و قبل از ذخیره‌ی نتیجه
صدا زده می‌شود؛ می‌تواند خروجی را پردازش و (مثلاً برای موجودی که JSON بزرگ است)
با خلاصه جایگزین کند. خطای post هرگز اجرا را نمی‌شکند.
"""
import json
import threading
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed

import config
from . import database as db

_cv = threading.Condition()
_active = 0


def parse_spec(spec):
    if isinstance(spec, str):
        try:
            spec = json.loads(spec or "{}")
        except ValueError:
            spec = {}
    return spec if isinstance(spec, dict) else {}


def resolve_targets(spec):
    """{"all":bool,"groups":[نام/شناسه],"hosts":[...]} → لیست hostname های موجود در کنسول."""
    spec = parse_spec(spec)
    existing = [r["hostname"] for r in db.thread_query("SELECT hostname FROM clients ORDER BY hostname")]
    if spec.get("all"):
        return existing
    out = []
    for g in spec.get("groups") or []:
        rows = db.thread_query(
            "SELECT c.hostname FROM clients c JOIN client_groups cg ON cg.client_id=c.id "
            "JOIN groups g ON g.id=cg.group_id WHERE g.name=? OR CAST(g.id AS TEXT)=?",
            (str(g), str(g)))
        out += [r["hostname"] for r in rows]
    known = set(existing)
    out += [str(h).strip().lower() for h in (spec.get("hosts") or []) if str(h).strip().lower() in known]
    return list(dict.fromkeys(out))


def host_status(hosts=None):
    rows = db.thread_query("SELECT hostname,status FROM clients")
    st = {r["hostname"]: r["status"] for r in rows}
    return st if hosts is None else {h: st.get(h, "unknown") for h in hosts}


def start_execution(user, task_name, shell, command, hosts, timeout=None, post=None,
                    limit=None, command_for=None):
    """اجرا را در پس‌زمینه شروع می‌کند و شناسه‌ی اجرا را برمی‌گرداند.

    command_for(host) -> command  (اختیاری) برای دستور مخصوص هر کلاینت.
    """
    global _active
    hosts = list(dict.fromkeys(hosts))
    eid = db.thread_execute(
        "INSERT INTO executions(user,task_name,shell,command,total,created_at) VALUES(?,?,?,?,?,?)",
        (user, task_name, shell, command[:20000], len(hosts), db.now()))
    for h in hosts:
        db.thread_execute(
            "INSERT INTO execution_targets(execution_id,hostname,status) VALUES(?,?,'pending')", (eid, h))
    with _cv:
        _active += 1
    threading.Thread(target=_worker, name=f"exec-{eid}", daemon=True,
                     args=(eid, hosts, shell, command, timeout, post, limit, command_for)).start()
    return eid


def _worker(eid, hosts, shell, command, timeout, post, limit, command_for):
    global _active
    from .winrm_client import run_command

    def one(host):
        db.thread_execute("UPDATE execution_targets SET status='running', started_at=? "
                          "WHERE execution_id=? AND hostname=?", (db.now(), eid, host))
        try:
            cmd = command_for(host) if command_for else command
            res = run_command(host, shell, cmd, timeout=timeout, limit=limit)
        except Exception as e:       # خطای ساخت دستور/ارسال فایل برای همین کلاینت؛ نباید در «در حال اجرا» بماند
            res = dict(ok=False, rc=None, output="", error=str(e), diag="")
        if post:
            try:
                res = post(host, res) or res
            except Exception:
                traceback.print_exc()
        db.thread_execute(
            "UPDATE execution_targets SET status=?, rc=?, output=?, error=?, diag=?, finished_at=? "
            "WHERE execution_id=? AND hostname=?",
            ("ok" if res["ok"] else "failed", res["rc"], (res["output"] or "")[:config.OUTPUT_LIMIT],
             res["error"], res["diag"], db.now(), eid, host))

    try:
        with ThreadPoolExecutor(max_workers=max(1, config.EXEC_WORKERS)) as pool:
            for f in as_completed([pool.submit(one, h) for h in hosts]):
                try:
                    f.result()
                except Exception:
                    traceback.print_exc()
        q = "SELECT COUNT(*) AS n FROM execution_targets WHERE execution_id=? AND status=?"
        ok = db.thread_query(q, (eid, "ok"))[0]["n"]
        failed = db.thread_query(q, (eid, "failed"))[0]["n"]
        db.thread_execute("UPDATE executions SET ok=?, failed=?, done=?, status='completed', finished_at=? WHERE id=?",
                          (ok, failed, ok + failed, db.now(), eid))
    finally:
        with _cv:
            _active -= 1
            _cv.notify_all()


def wait_idle(timeout=20):
    """(برای تست) صبر می‌کند تا همه‌ی اجراهای پس‌زمینه تمام شوند."""
    with _cv:
        return _cv.wait_for(lambda: _active == 0, timeout)
