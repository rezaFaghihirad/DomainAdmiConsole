"""صفحه‌ها و API ویژگی‌های مدیریتی: زمان‌بندی، موجودی، هشدار، انطباق، نصب نرم‌افزار، کنترل از راه دور.

قاعده‌ی دسترسی: مشاهده برای هر کاربر واردشده؛ هر تغییر/اجرا فقط ادمین.
هر تغییر مهم در لاگ ممیزی ثبت می‌شود.
"""
import io
import os
from datetime import datetime, timedelta
from functools import wraps

from flask import (Blueprint, Response, abort, jsonify, render_template, request, send_file, session)

from . import (alerts, auth, compliance, compliance_templates, database as db, executor, inventory, notifiers,
               packages, remote, scheduler, tasks_library, vnc)

bp = Blueprint("ops", __name__)


def _user():
    return session.get("username", "-")


def _body():
    return request.get_json(force=True, silent=True) or {}


def jsonapi(fn):
    """ValueError را به خطای ۴۰۰ با پیام فارسی تبدیل می‌کند."""
    @wraps(fn)
    def w(*a, **k):
        try:
            return fn(*a, **k)
        except ValueError as e:
            return jsonify(error=str(e)), 400
    return w


def _csv(text, filename):
    return Response(text, mimetype="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


# ================= صفحه‌ها =================
def _page(name):
    @auth.login_required
    def view():
        return render_template(name)
    view.__name__ = "page_" + name.split(".")[0]
    return view


for _route, _tpl in (("/schedules", "schedules.html"), ("/inventory", "inventory.html"),
                     ("/alerts", "alerts.html"), ("/compliance", "compliance.html"),
                     ("/packages", "packages.html")):
    bp.add_url_rule(_route, view_func=_page(_tpl))


# ================= گزینه‌های مشترک فرم‌ها =================
@bp.get("/api/ops/options")
@auth.login_required
def api_options():
    tasks = [dict(id=t["id"], name=t["name"], cat=t["cat"], danger=t["danger"],
                  params=[dict(key=p["key"], label=p["label"], default=p["default"]) for p in t["params"]])
             for items in tasks_library.grouped().values() for t in items]
    return jsonify(
        tasks=tasks,
        groups=[r["name"] for r in db.thread_query("SELECT name FROM groups ORDER BY name")],
        clients=[dict(hostname=r["hostname"], status=r["status"])
                 for r in db.thread_query("SELECT hostname,status FROM clients ORDER BY hostname")],
        policies=[dict(id=r["id"], name=r["name"]) for r in db.thread_query("SELECT id,name FROM policies ORDER BY name")],
        packages=[dict(id=r["id"], name=r["name"], version=r["version"])
                  for r in db.thread_query("SELECT id,name,version FROM packages ORDER BY name")],
        is_admin=bool(session.get("is_admin")))


# ================= ۱) زمان‌بندی =================
def _sched_label(s, tmap, pmap, kmap):
    if s["kind"] == "task":
        return tmap.get(s["ref"], "(تسک حذف شده)")
    if s["kind"] == "policy":
        return pmap.get(s["ref"], "(سیاست حذف شده)") + (" — اصلاح" if s["params"].get("action") == "fix" else " — بررسی")
    if s["kind"] == "deploy":
        return kmap.get(s["ref"], "(بسته حذف شده)") + " — " + {"install": "نصب", "uninstall": "حذف",
                                                                 "detect": "تشخیص"}.get(s["params"].get("action"), "")
    return "جمع‌آوری موجودی"


@bp.get("/api/schedules")
@auth.login_required
def api_schedules():
    tmap = {t["id"]: t["name"] for t in tasks_library.list_tasks(include_hidden=True)}
    pmap = {str(r["id"]): r["name"] for r in db.thread_query("SELECT id,name FROM policies")}
    kmap = {str(r["id"]): r["name"] for r in db.thread_query("SELECT id,name FROM packages")}
    rows = scheduler.list_all()
    for s in rows:
        s["ref_label"] = _sched_label(s, tmap, pmap, kmap)
    return jsonify(schedules=rows)


@bp.post("/api/schedules/save")
@auth.admin_required
@jsonapi
def api_schedules_save():
    d = _body()
    if d.get("kind") == "task":
        t = tasks_library.get_task(str(d.get("ref")))
        if t and t["danger"] and not d.get("confirm"):
            raise ValueError("این تسک «حساس» است؛ تأیید صریح لازم است")
    sid = scheduler.save(d, _user(), int(d["id"]) if d.get("id") else None)
    auth.audit("schedule_save", f"{sid}: {d.get('name')} [{d.get('kind')}/{d.get('ref')}] {d.get('mode')}")
    return jsonify(id=sid)


@bp.post("/api/schedules/toggle")
@auth.admin_required
@jsonapi
def api_schedules_toggle():
    d = _body()
    scheduler.set_enabled(int(d.get("id")), bool(d.get("enabled")))
    auth.audit("schedule_toggle", f"{d.get('id')} enabled={bool(d.get('enabled'))}")
    return jsonify(ok=True)


@bp.post("/api/schedules/run")
@auth.admin_required
@jsonapi
def api_schedules_run():
    d = _body()
    eid = scheduler.run_now(int(d.get("id")), _user())
    auth.audit("schedule_run", str(d.get("id")))
    return jsonify(execution_id=eid)


@bp.post("/api/schedules/delete")
@auth.admin_required
@jsonapi
def api_schedules_delete():
    d = _body()
    scheduler.delete(int(d.get("id")))
    auth.audit("schedule_delete", str(d.get("id")))
    return jsonify(ok=True)


@bp.post("/api/schedules/queue")
@auth.login_required
def api_schedules_queue():
    sid = int(_body().get("id") or 0)
    rows = db.thread_query("SELECT hostname,queued_at,expires_at,state FROM schedule_queue WHERE schedule_id=? "
                           "ORDER BY id DESC LIMIT 200", (sid,))
    return jsonify(queue=[dict(r) for r in rows])


# ================= ۲) موجودی =================
@bp.get("/api/inventory/hw")
@auth.login_required
def api_inv_hw():
    return jsonify(rows=inventory.hw_rows(), never=inventory.never_collected())


@bp.get("/api/inventory/sw")
@auth.login_required
def api_inv_sw():
    q = request.args.get("q", "")
    if request.args.get("summary"):
        return jsonify(rows=inventory.sw_summary(q))
    return jsonify(rows=inventory.sw_search(q))


@bp.get("/api/inventory/changes")
@auth.login_required
def api_inv_changes():
    return jsonify(rows=inventory.changes(request.args.get("host", "")))


@bp.get("/api/inventory/host")
@auth.login_required
def api_inv_host():
    d = inventory.host_detail(request.args.get("host", "").strip().lower())
    return jsonify(found=bool(d), **(d or {}))


@bp.post("/api/inventory/collect")
@auth.admin_required
@jsonapi
def api_inv_collect():
    d = _body()
    hosts = executor.resolve_targets(d.get("targets") or {"hosts": [d.get("host")]})
    if not hosts:
        raise ValueError("کلاینتی انتخاب نشده است")
    eid = scheduler.dispatch("inventory", "", {}, hosts, _user(), "جمع‌آوری موجودی")
    auth.audit("inventory_collect", f"{len(hosts)} hosts")
    return jsonify(execution_id=eid, hosts=len(hosts))


@bp.post("/api/inventory/enable-daily")
@auth.admin_required
@jsonapi
def api_inv_daily():
    if db.thread_query("SELECT 1 FROM schedules WHERE kind='inventory'"):
        raise ValueError("زمان‌بندی موجودی از قبل وجود دارد (صفحه‌ی «زمان‌بندی»)")
    sid = scheduler.save(dict(name="جمع‌آوری روزانه‌ی موجودی", kind="inventory", ref="", params={},
                              targets={"all": True}, mode="daily", time_of_day="12:30",
                              offline_policy="wait", wait_hours=72), _user())
    auth.audit("schedule_save", f"{sid}: inventory daily")
    return jsonify(id=sid)


@bp.get("/inventory/hardware.csv")
@auth.login_required
def csv_hw():
    return _csv(inventory.to_csv(inventory.hw_rows(), inventory.HW_COLUMNS), "inventory-hardware.csv")


@bp.get("/inventory/software.csv")
@auth.login_required
def csv_sw():
    q = request.args.get("q", "")
    return _csv(inventory.to_csv(inventory.sw_search(q, limit=200000), inventory.SW_COLUMNS), "inventory-software.csv")


@bp.get("/inventory/software-summary.csv")
@auth.login_required
def csv_swsum():
    return _csv(inventory.to_csv(inventory.sw_summary(request.args.get("q", ""), limit=200000),
                                 inventory.SWSUM_COLUMNS), "inventory-software-summary.csv")


@bp.get("/inventory/changes.csv")
@auth.login_required
def csv_changes():
    return _csv(inventory.to_csv(inventory.changes(request.args.get("host", ""), limit=50000), inventory.CH_COLUMNS),
                "inventory-changes.csv")


# ================= ۳) هشدارها =================
@bp.get("/api/alerts/summary")
@auth.login_required
def api_alert_summary():
    return jsonify(open=alerts.open_count())


@bp.get("/api/alerts/events")
@auth.login_required
def api_alert_events():
    st = "resolved" if request.args.get("state") == "resolved" else "open"
    return jsonify(events=alerts.events(st))


@bp.post("/api/alerts/ack")
@auth.admin_required
def api_alert_ack():
    alerts.ack(int(_body().get("id") or 0), _user())
    return jsonify(ok=True)


@bp.get("/api/alerts/rules")
@auth.login_required
def api_alert_rules():
    return jsonify(rules=alerts.list_rules(),
                   types={k: dict(label=v["label"], unit=v["unit"], default=v["default"]) for k, v in alerts.TYPES.items()})


@bp.post("/api/alerts/rules/save")
@auth.admin_required
@jsonapi
def api_alert_rule_save():
    d = _body()
    rid = alerts.save_rule(d, int(d["id"]) if d.get("id") else None)
    auth.audit("alert_rule_save", f"{rid}: {d.get('name')}")
    return jsonify(id=rid)


@bp.post("/api/alerts/rules/delete")
@auth.admin_required
def api_alert_rule_delete():
    alerts.delete_rule(int(_body().get("id") or 0))
    auth.audit("alert_rule_delete", str(_body().get("id")))
    return jsonify(ok=True)


@bp.post("/api/alerts/rules/seed")
@auth.admin_required
@jsonapi
def api_alert_seed():
    n = alerts.defaults_seed()
    if not n:
        raise ValueError("قانونی از قبل وجود دارد")
    return jsonify(created=n)


@bp.get("/api/alerts/settings")
@auth.admin_required
def api_alert_settings():
    return jsonify(settings=notifiers.public_settings(), log=notifiers.recent_log(30))


@bp.post("/api/alerts/settings")
@auth.admin_required
@jsonapi
def api_alert_settings_save():
    notifiers.save_settings(_body())
    auth.audit("alert_settings_save", "voip/webhook")
    return jsonify(ok=True)


@bp.post("/api/alerts/test")
@auth.admin_required
@jsonapi
def api_alert_test():
    ch = _body().get("channel")
    if ch not in ("voip", "webhook"):
        raise ValueError("کانال نامعتبر است")
    res = alerts.test_notify(ch)
    auth.audit("alert_test", ch)
    return jsonify(results=res)


# ================= ۴) انطباق =================
@bp.get("/api/compliance/templates")
@auth.login_required
def api_comp_templates():
    return jsonify(templates=compliance.public_templates())


@bp.get("/api/compliance/summary")
@auth.login_required
def api_comp_summary():
    return jsonify(policies=compliance.summary())


@bp.get("/api/compliance/results")
@auth.login_required
@jsonapi
def api_comp_results():
    r = compliance.results(int(request.args.get("id") or 0))
    if not r:
        raise ValueError("سیاست پیدا نشد")
    return jsonify(policy=r[0], rows=r[1])


@bp.get("/compliance/<int:pid>.csv")
@auth.login_required
def csv_compliance(pid):
    r = compliance.results(pid)
    if not r:
        abort(404)
    return _csv(inventory.to_csv(r[1], compliance.RESULT_COLUMNS), f"compliance-{pid}.csv")


@bp.post("/api/compliance/save")
@auth.admin_required
@jsonapi
def api_comp_save():
    d = _body()
    pid = compliance.save(d, _user(), int(d["id"]) if d.get("id") else None)
    auth.audit("policy_save", f"{pid}: {d.get('name')} [{d.get('template')}] enforce={bool(d.get('enforce'))}")
    return jsonify(id=pid)


@bp.post("/api/compliance/delete")
@auth.admin_required
def api_comp_delete():
    compliance.delete(int(_body().get("id") or 0))
    auth.audit("policy_delete", str(_body().get("id")))
    return jsonify(ok=True)


@bp.post("/api/compliance/run")
@auth.admin_required
@jsonapi
def api_comp_run():
    d = _body()
    pid, action = int(d.get("id") or 0), d.get("action")
    pol = compliance.get(pid)
    if not pol:
        raise ValueError("سیاست پیدا نشد")
    status = executor.host_status()
    if action == "fix":
        hosts = [h for h in compliance.noncompliant_hosts(pid) if status.get(h) == "online"]
    elif action == "check":
        hosts = [h for h in executor.resolve_targets(pol["targets"]) if status.get(h) == "online"]
    else:
        raise ValueError("عملیات نامعتبر است")
    if not hosts:
        raise ValueError("هیچ کلاینت آنلاینی برای این عملیات نیست")
    eid = compliance.run(pid, action, hosts, _user())
    auth.audit("policy_" + action, f"{pid}: {pol['name']} → {len(hosts)} hosts")
    return jsonify(execution_id=eid, hosts=len(hosts))


# ================= ۵) نصب نرم‌افزار =================
@bp.get("/api/packages")
@auth.login_required
def api_packages():
    rows = packages.list_packages()
    for r in rows:
        r.pop("sha256", None) if not session.get("is_admin") else None
    return jsonify(packages=rows, max_mb=int(getattr(packages.config, "MAX_UPLOAD_MB", 1024)))


@bp.get("/api/packages/states")
@auth.login_required
@jsonapi
def api_package_states():
    pid = int(request.args.get("id") or 0)
    if not packages.get(pid):
        raise ValueError("بسته پیدا نشد")
    return jsonify(rows=packages.states(pid))


@bp.get("/packages/<int:pid>.csv")
@auth.login_required
def csv_package(pid):
    if not packages.get(pid):
        abort(404)
    return _csv(inventory.to_csv(packages.states(pid), packages.STATE_COLUMNS), f"package-{pid}.csv")


@bp.post("/api/packages/upload")
@auth.admin_required
@jsonapi
def api_package_upload():
    f = request.files.get("file")
    if not f or not f.filename:
        raise ValueError("فایلی انتخاب نشده است")
    pid = packages.create(request.form.to_dict(), f.stream, f.filename, _user())
    p = packages.get(pid)
    auth.audit("package_upload", f"{pid}: {p['name']} {p['filename']} {p['size']}B sha256={p['sha256']}")
    return jsonify(id=pid, sha256=p["sha256"], size=p["size"])


@bp.post("/api/packages/update")
@auth.admin_required
@jsonapi
def api_package_update():
    d = _body()
    packages.update_meta(int(d.get("id") or 0), d)
    auth.audit("package_update", f"{d.get('id')}: {d.get('name')}")
    return jsonify(ok=True)


@bp.post("/api/packages/delete")
@auth.admin_required
def api_package_delete():
    packages.delete(int(_body().get("id") or 0))
    auth.audit("package_delete", str(_body().get("id")))
    return jsonify(ok=True)


@bp.post("/api/packages/deploy")
@auth.admin_required
@jsonapi
def api_package_deploy():
    """اجرای نصب/حذف/تشخیص: همین حالا، «وقتی آنلاین شد» یا در زمان مشخص (همه از طریق زمان‌بند)."""
    d = _body()
    pkg = packages.get(int(d.get("id") or 0))
    if not pkg:
        raise ValueError("بسته پیدا نشد")
    action, mode = d.get("action"), d.get("mode", "now")
    if action not in packages.ACTIONS:
        raise ValueError("عملیات نامعتبر است")
    label = {"install": "نصب", "uninstall": "حذف", "detect": "تشخیص نصب"}[action]
    delivery = d.get("delivery") if d.get("delivery") in packages.DELIVERY else packages.default_delivery()
    sd = dict(name=f"{label}: {pkg['name']}", kind="deploy", ref=str(pkg["id"]), params={"action": action, "delivery": delivery},
              targets=d.get("targets") or {}, offline_policy=d.get("offline_policy", "wait"),
              wait_hours=d.get("wait_hours") or 168)
    if mode == "now":
        sd.update(mode="once", run_at=(datetime.now() - timedelta(minutes=1)).strftime(scheduler.FMT))
    elif mode == "on_online":
        sd.update(mode="on_online")
    elif mode == "once":
        sd.update(mode="once", run_at=d.get("run_at"))
    else:
        raise ValueError("حالت اجرا نامعتبر است")
    sid = scheduler.save(sd, _user())
    if mode == "now":
        scheduler.fire_due_now()
    auth.audit("package_deploy", f"{pkg['id']}:{pkg['name']} {action} mode={mode} schedule={sid}")
    s = scheduler.get(sid)
    return jsonify(schedule_id=sid, execution_id=s.get("last_execution_id"), status=s.get("last_status"))


@bp.get("/dl/<int:pid>/<exp>/<sig>/<path:fname>")
def download_package(pid, exp, sig, fname):
    """دانلود بسته توسط کلاینت (بدون لاگین؛ با لینک امضاشده‌ی کوتاه‌مدت)."""
    p = packages.verify(pid, exp, sig)
    if not p or fname != p["filename"] or not os.path.isfile(packages.file_path(p)):
        abort(404)
    auth.audit("package_download", f"{pid}:{p['name']}", user=f"client:{request.remote_addr}")
    return send_file(packages.file_path(p), as_attachment=True, download_name=p["filename"], max_age=0)


# ================= ۷) کنترل از راه دور =================
def _known_host(host):
    host = (host or "").strip().lower()
    if not db.thread_query("SELECT 1 FROM clients WHERE hostname=?", (host,)):
        abort(404)
    return host


@bp.post("/api/remote/sessions")
@auth.admin_required
def api_remote_sessions():
    host = _known_host(_body().get("host"))
    rows, err = remote.sessions(host)
    return jsonify(sessions=rows, error=err, tools=remote.tools(host))


@bp.get("/remote/<host>.rdp")
@auth.admin_required
def remote_rdp(host):
    host = _known_host(host)
    auth.audit("remote_rdp", host)
    return Response(remote.rdp_file(host), mimetype="application/x-rdp",
                    headers={"Content-Disposition": f'attachment; filename="{host}.rdp"'})


@bp.get("/remote/<host>/shadow")
@auth.admin_required
@jsonapi
def remote_shadow(host):
    host = _known_host(host)
    try:
        sid = int(request.args.get("id", ""))
    except ValueError:
        raise ValueError("شناسه‌ی سشن نامعتبر است")
    control = request.args.get("control", "1") == "1"
    consent = request.args.get("consent", "1") == "1"
    auth.audit("remote_shadow", f"{host} session={sid} control={control} consent={consent}")
    return Response(remote.shadow_cmd(host, sid, control, consent), mimetype="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="assist-{host.split(".")[0]}-{sid}.cmd"'})


@bp.post("/api/vnc/status")
@auth.admin_required
def api_vnc_status():
    host = _known_host(_body().get("host"))
    return jsonify(vnc.status(host))


@bp.get("/remote/<host>/vnc.cmd")
@auth.admin_required
@jsonapi
def remote_vnc(host):
    host = _known_host(host)
    try:
        port = vnc.check_port(request.args.get("port", "5900"))
    except ValueError:
        raise ValueError("شماره‌ی پورت نامعتبر است")
    auth.audit("remote_vnc", f"{host}:{port}")
    return Response(vnc.launcher_cmd(host, port), mimetype="application/octet-stream",
                    headers={"Content-Disposition": f'attachment; filename="vnc-{host.split(".")[0]}-{port}.cmd"'})
