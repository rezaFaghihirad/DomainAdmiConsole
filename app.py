"""کنسول مدیریت ریموت کلاینت‌های دامین — اپلیکیشن Flask.

صفحات: ورود، داشبورد کلاینت‌ها، صفحه‌ی هر کلاینت، تاریخچه، کاربران، ممیزی
APIها: لیست کلاینت‌ها/تسک‌ها، اجرای دستور (تکی/گروهی/همه)، کشف از AD، گروه‌ها
"""
import io
import json
import os
import re
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import timedelta

from flask import (Flask, abort, flash, jsonify, redirect, render_template,
                   request, session, url_for)

import config
from console import (ad_discovery, auth, database as dbm, executor, ops_api, packages, polling,
                     scheduler, tasks_library, terminal)
from console.diagnostics import diagnose

app = Flask(__name__, template_folder="webui/templates", static_folder="webui/static")
app.json.ensure_ascii = False


def _load_secret_key():
    """SECRET_KEY از config/محیط؛ در نبود آن، کلید تصادفی در data/secret_key ماندگار می‌شود."""
    if config.SECRET_KEY:
        return config.SECRET_KEY
    os.makedirs(config.DATA_DIR, exist_ok=True)
    path = os.path.join(config.DATA_DIR, "secret_key")
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            s = f.read().strip()
        if s:
            return s
    s = secrets.token_hex(32)
    with open(path, "w", encoding="utf-8") as f:
        f.write(s)
    return s


app.config["SECRET_KEY"] = _load_secret_key()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=config.SESSION_LIFETIME_MIN),
    # فقط مسیر آپلود بسته‌ها اجازه‌ی حجم بزرگ دارد (در _guard برای بقیه ۲MB اعمال می‌شود)
    MAX_CONTENT_LENGTH=(int(getattr(config, "MAX_UPLOAD_MB", 1024)) + 16) * 1024 * 1024,
)
SMALL_BODY_LIMIT = 2 * 1024 * 1024
UPLOAD_PATH = "/api/packages/upload"

dbm.init_db()
packages.set_secret(app.config["SECRET_KEY"])
app.register_blueprint(ops_api.bp)
app.teardown_appcontext(dbm.close_db)


# ---------- فیلترها و کانتکست ----------
def _from_json(s):
    try:
        return json.loads(s) if s else None
    except Exception:
        return None


app.jinja_env.filters["from_json"] = _from_json


@app.context_processor
def _inject():
    return dict(csrf_token=auth.csrf_token,
                is_admin=bool(session.get("is_admin")),
                username=session.get("username"))


# ---------- محافظت سراسری: CSRF + انقضای بی‌کاری سشن ----------
@app.before_request
def _guard():
    ep = request.endpoint or ""
    if ep in ("static", "healthz"):
        return None
    if (request.content_length or 0) > SMALL_BODY_LIMIT and request.path != UPLOAD_PATH:
        return jsonify(error="حجم درخواست بیش از حد مجاز است"), 413
    if request.method == "POST" and not auth.csrf_valid():
        if request.path.startswith("/api/"):
            return jsonify(error="توکن CSRF نامعتبر است"), 400
        return "توکن CSRF نامعتبر است — صفحه را رفرش کنید.", 400
    if "uid" in session:
        last = session.get("_last", time.time())
        if time.time() - last > config.SESSION_LIFETIME_MIN * 60:
            session.clear()
            if request.path.startswith("/api/"):
                return jsonify(error="نشست منقضی شد — دوباره وارد شوید"), 401
            return redirect(url_for("login"))
        session["_last"] = time.time()
    return None


@app.errorhandler(401)
def _err401(e):
    if request.path.startswith("/api/"):
        return jsonify(error="ابتدا وارد شوید"), 401
    return redirect(url_for("login"))


@app.errorhandler(403)
def _err403(e):
    if request.path.startswith("/api/"):
        return jsonify(error="دسترسی ندارید"), 403
    return render_template("error.html", code=403, msg="شما به این بخش دسترسی ندارید."), 403


@app.errorhandler(404)
def _err404(e):
    if request.path.startswith("/api/"):
        return jsonify(error="یافت نشد"), 404
    return render_template("error.html", code=404, msg="صفحه‌ی موردنظر پیدا نشد."), 404


@app.errorhandler(Exception)
def _err500(e):
    if request.path.startswith("/api/"):
        return jsonify(error=f"خطای داخلی: {e}"), 500
    return render_template("error.html", code=500, msg=str(e)), 500


# ---------- راه‌اندازی اولیه (ساخت ادمین) ----------
@app.get("/setup")
def setup():
    if auth.count_users():
        return redirect(url_for("login"))
    return render_template("setup.html", error=None)


@app.post("/setup")
def setup_post():
    if auth.count_users():
        return redirect(url_for("login"))
    username = (request.form.get("username") or "").strip().lower()
    password = request.form.get("password") or ""
    confirm = request.form.get("confirm") or ""
    if not re.fullmatch(r"[a-z0-9_\.\-]{3,32}", username):
        return render_template("setup.html", error="نام کاربری باید ۳ تا ۳۲ کاراکتر انگلیسی/عدد باشد."), 400
    if len(password) < 8:
        return render_template("setup.html", error="رمز عبور باید حداقل ۸ کاراکتر باشد."), 400
    if password != confirm:
        return render_template("setup.html", error="تکرار رمز عبور مطابقت ندارد."), 400
    user = auth.create_user(username, password, is_admin=True)
    auth.audit("setup_admin_created", username, user=username)
    return _render_secret_page(username, user["totp_secret"])


def _render_secret_page(username, secret, template="setup_done.html", **extra):
    uri = auth.provisioning_uri(username, secret)
    return render_template(template, username=username, secret=secret,
                           uri=uri, qr=_qr_svg(uri), **extra)


def _qr_svg(uri):
    """SVG کد QR برای اسکن otpauth در اپ Google Authenticator و مشابه آن."""
    try:
        import qrcode
        import qrcode.image.svg
        qr = qrcode.QRCode(image_factory=qrcode.image.svg.SvgPathImage,
                           box_size=14, border=2)
        qr.add_data(uri)
        qr.make(fit=True)
        img = qr.make_image()
        try:
            return img.to_string(encoding="unicode")
        except Exception:
            buf = io.StringIO()
            img.save(buf, kind="svg")
            return buf.getvalue()
    except Exception:
        return ""


# ---------- ورود / خروج ----------
@app.route("/login", methods=["GET", "POST"])
def login():
    if "uid" in session:
        return redirect(url_for("dashboard"))
    error = None
    if request.method == "POST":
        if auth.ip_blocked():
            error = "تلاش‌های ناموفق بیش از حد مجاز است؛ چند دقیقه بعد دوباره تلاش کنید."
        else:
            user = auth.get_user_by_username((request.form.get("username") or "").strip().lower())
            password = request.form.get("password") or ""
            if user and user["active"] and auth.check_password(user["password_hash"], password):
                if auth.verify_totp(user["totp_secret"], request.form.get("totp") or ""):
                    auth.login_user_row(user)
                    auth.clear_fails()
                    auth.audit("login_success")
                    nxt = request.args.get("next") or url_for("dashboard")
                    if not nxt.startswith("/"):
                        nxt = url_for("dashboard")
                    return redirect(nxt)
                error = "کد دومرحله‌ای (2FA) اشتباه است."
            else:
                error = "نام کاربری یا رمز عبور اشتباه است."
            if error:
                auth.record_fail()
                auth.audit("login_failed", request.form.get("username", ""))
    return render_template("login.html", error=error)


@app.post("/logout")
def logout():
    auth.audit("logout")
    session.clear()
    return redirect(url_for("login"))


# ---------- صفحات ----------
@app.get("/")
@auth.login_required
def dashboard():
    clients = dbm.query("SELECT * FROM clients ORDER BY hostname")
    groups = dbm.query("SELECT * FROM groups ORDER BY name")
    ous = sorted({c["ou"] for c in clients if c["ou"]})
    problems = [c for c in clients if c["status"] != "online" and c["last_error"]]
    return render_template("dashboard.html", clients=clients, groups=groups,
                           ous=ous, problems=problems)


@app.get("/client/<hostname>")
@auth.login_required
def client_page(hostname):
    rows = dbm.query("SELECT * FROM clients WHERE hostname=?", (hostname,))
    if not rows:
        abort(404)
    recent = dbm.query(
        """SELECT et.*, e.task_name, e.user, e.created_at AS exec_time
           FROM execution_targets et JOIN executions e ON e.id=et.execution_id
           WHERE et.hostname=? ORDER BY et.id DESC LIMIT 15""", (hostname,))
    return render_template("client.html", c=rows[0],
                           tasks=tasks_library.grouped(), recent=recent)


@app.get("/history")
@auth.login_required
def history():
    rows = dbm.query("SELECT * FROM executions ORDER BY id DESC LIMIT 200")
    return render_template("history.html", rows=rows)


@app.get("/history/<int:eid>")
@auth.login_required
def history_detail(eid):
    ex = dbm.query("SELECT * FROM executions WHERE id=?", (eid,))
    if not ex:
        abort(404)
    targets = dbm.query(
        "SELECT * FROM execution_targets WHERE execution_id=? ORDER BY id", (eid,))
    return render_template("history_detail.html", e=ex[0], targets=targets)


@app.get("/audit")
@auth.admin_required
def audit_page():
    rows = dbm.query("SELECT * FROM audit_log ORDER BY id DESC LIMIT 500")
    return render_template("audit.html", rows=rows)


# ---------- مدیریت کاربران (فقط ادمین) ----------
def _users_ctx():
    return dbm.query("SELECT * FROM users ORDER BY id")


@app.get("/users")
@auth.admin_required
def users_page():
    return render_template("users.html", users=_users_ctx(), new_user=None, new_totp=None)


@app.post("/users/create")
@auth.admin_required
def users_create():
    username = (request.form.get("username") or "").strip().lower()
    password = request.form.get("password") or ""
    if not re.fullmatch(r"[a-z0-9_\.\-]{3,32}", username):
        flash("نام کاربری باید ۳ تا ۳۲ کاراکتر انگلیسی/عدد باشد.", "error")
    elif len(password) < 8:
        flash("رمز عبور باید حداقل ۸ کاراکتر باشد.", "error")
    elif auth.get_user_by_username(username):
        flash("این نام کاربری قبلاً ثبت شده است.", "error")
    else:
        user = auth.create_user(username, password,
                                is_admin=request.form.get("is_admin") == "on")
        auth.audit("user_create", username)
        return _render_secret_page(username, user["totp_secret"],
                                   template="users.html", users=_users_ctx(),
                                   new_user=dict(username=username,
                                                 secret=user["totp_secret"],
                                                 uri=auth.provisioning_uri(username, user["totp_secret"]),
                                                 qr=_qr_svg(auth.provisioning_uri(username, user["totp_secret"]))),
                                   new_totp=None)
    return render_template("users.html", users=_users_ctx(), new_user=None, new_totp=None)


@app.post("/users/<int:uid>/toggle")
@auth.admin_required
def users_toggle(uid):
    user = auth.get_user(uid)
    if not user:
        abort(404)
    if user["id"] == session["uid"]:
        flash("نمی‌توانید حساب خودتان را غیرفعال کنید.", "error")
    elif user["is_admin"] and user["active"] and _count_active_admins() <= 1:
        flash("حداقل یک ادمین فعال باید باقی بماند.", "error")
    else:
        dbm.execute("UPDATE users SET active=? WHERE id=?", (0 if user["active"] else 1, uid))
        auth.audit("user_toggle", f"{user['username']} → {'فعال' if not user['active'] else 'غیرفعال'}")
    return redirect(url_for("users_page"))


@app.post("/users/<int:uid>/reset_totp")
@auth.admin_required
def users_reset_totp(uid):
    user = auth.get_user(uid)
    if not user:
        abort(404)
    secret = auth.new_totp_secret()
    dbm.execute("UPDATE users SET totp_secret=? WHERE id=?", (secret, uid))
    auth.audit("user_totp_reset", user["username"])
    return _render_secret_page(user["username"], secret,
                               template="users.html", users=_users_ctx(), new_user=None,
                               new_totp=dict(username=user["username"], secret=secret,
                                             uri=auth.provisioning_uri(user["username"], secret),
                                             qr=_qr_svg(auth.provisioning_uri(user["username"], secret))))


@app.post("/users/<int:uid>/delete")
@auth.admin_required
def users_delete(uid):
    user = auth.get_user(uid)
    if not user:
        abort(404)
    if user["id"] == session["uid"]:
        flash("نمی‌توانید حساب خودتان را حذف کنید.", "error")
    elif user["is_admin"] and _count_active_admins() <= 1:
        flash("حداقل یک ادمین فعال باید باقی بماند.", "error")
    else:
        dbm.execute("DELETE FROM users WHERE id=?", (uid,))
        auth.audit("user_delete", user["username"])
    return redirect(url_for("users_page"))


def _count_active_admins():
    return dbm.query("SELECT COUNT(*) AS n FROM users WHERE is_admin=1 AND active=1")[0]["n"]


# ---------- APIها ----------
@app.get("/healthz")
def healthz():
    return jsonify(status="ok")


@app.get("/api/tasks")
@auth.login_required
def api_tasks():
    out = []
    flat = [t for items in tasks_library.grouped().values() for t in items]
    for t in flat:
        out.append(dict(id=t["id"], name=t["name"], cat=t["cat"], shell=t["shell"],
                        danger=t["danger"], desc=t["desc"],
                        params=[dict(key=p["key"], label=p["label"], default=p["default"])
                                for p in t.get("params", [])]))
    return jsonify(tasks=out)


@app.get("/api/clients")
@auth.login_required
def api_clients():
    clients = [dict(r) for r in dbm.query("SELECT * FROM clients ORDER BY hostname")]
    groups = []
    for g in dbm.query("SELECT * FROM groups ORDER BY name"):
        hosts = [r["hostname"] for r in dbm.query(
            """SELECT c.hostname FROM clients c JOIN client_groups cg
               ON c.id=cg.client_id WHERE cg.group_id=? ORDER BY c.hostname""", (g["id"],))]
        groups.append(dict(id=g["id"], name=g["name"], hosts=hosts))
    ous = sorted({c["ou"] for c in clients if c["ou"]})
    return jsonify(clients=clients, groups=groups, ous=ous)


@app.post("/api/clients/add")
@auth.login_required
def api_clients_add():
    data = request.get_json(force=True, silent=True) or {}
    hostname = (data.get("hostname") or "").strip().lower()
    if not re.fullmatch(r"[a-z0-9][a-z0-9\.\-]{2,253}", hostname):
        return jsonify(error="نام کلاینت معتبر نیست (مثال: pc01.smrw.local)"), 400
    if dbm.query("SELECT 1 FROM clients WHERE hostname=?", (hostname,)):
        return jsonify(error="این کلاینت قبلاً ثبت شده است"), 400
    dbm.execute("INSERT INTO clients(hostname,updated_at) VALUES(?,?)", (hostname, dbm.now()))
    auth.audit("client_add", hostname)
    return jsonify(ok=True)


@app.post("/api/clients/delete")
@auth.login_required
def api_clients_delete():
    data = request.get_json(force=True, silent=True) or {}
    hosts = [h.strip().lower() for h in (data.get("hostnames") or []) if h and h.strip()]
    n = 0
    for h in hosts:
        row = dbm.query("SELECT id FROM clients WHERE hostname=?", (h,))
        if not row:
            continue
        dbm.execute("DELETE FROM client_groups WHERE client_id=?", (row[0]["id"],))
        dbm.execute("DELETE FROM clients WHERE id=?", (row[0]["id"],))
        n += 1
    auth.audit("client_delete", f"n={n}: {', '.join(hosts[:20])}")
    return jsonify(deleted=n)


@app.post("/api/discover")
@auth.login_required
def api_discover():
    try:
        added, updated, total = ad_discovery.discover()
    except Exception as e:
        return jsonify(error=str(e)), 500
    auth.audit("ad_discover", f"added={added} updated={updated} total={total}")
    return jsonify(added=added, updated=updated, total=total)


@app.post("/api/clients/refresh")
@auth.login_required
def api_clients_refresh():
    data = request.get_json(force=True, silent=True) or {}
    if data.get("all") or not data.get("hostnames"):
        hosts = [r["hostname"] for r in dbm.query("SELECT hostname FROM clients")]
    else:
        hosts = [h.strip().lower() for h in data["hostnames"] if h and h.strip()]
    hosts = hosts[:100]
    if not hosts:
        return jsonify(started=0)

    def work():
        from console.winrm_client import poll_one
        with ThreadPoolExecutor(max_workers=min(20, len(hosts))) as pool:
            list(pool.map(poll_one, hosts))

    threading.Thread(target=work, daemon=True).start()
    auth.audit("clients_refresh", f"n={len(hosts)}")
    return jsonify(started=len(hosts))


@app.post("/api/groups/create")
@auth.login_required
def api_groups_create():
    data = request.get_json(force=True, silent=True) or {}
    name = (data.get("name") or "").strip()
    if not name or len(name) > 60:
        return jsonify(error="نام گروه نامعتبر است"), 400
    if dbm.query("SELECT 1 FROM groups WHERE name=?", (name,)):
        return jsonify(error="گروهی با این نام موجود است"), 400
    gid = dbm.execute("INSERT INTO groups(name,created_at) VALUES(?,?)", (name, dbm.now()))
    auth.audit("group_create", name)
    return jsonify(group_id=gid)


@app.post("/api/groups/assign")
@auth.login_required
def api_groups_assign():
    data = request.get_json(force=True, silent=True) or {}
    gid = int(data.get("group_id") or 0)
    if not dbm.query("SELECT 1 FROM groups WHERE id=?", (gid,)):
        return jsonify(error="گروه یافت نشد"), 404
    hosts = [h.strip().lower() for h in (data.get("hostnames") or []) if h and h.strip()]
    n = 0
    for h in hosts:
        row = dbm.query("SELECT id FROM clients WHERE hostname=?", (h,))
        if not row:
            continue
        dbm.execute("INSERT OR IGNORE INTO client_groups(client_id,group_id) VALUES(?,?)",
                    (row[0]["id"], gid))
        n += 1
    auth.audit("group_assign", f"group_id={gid} n={n}")
    return jsonify(assigned=n)


@app.post("/api/groups/delete")
@auth.login_required
def api_groups_delete():
    data = request.get_json(force=True, silent=True) or {}
    gid = int(data.get("group_id") or 0)
    dbm.execute("DELETE FROM client_groups WHERE group_id=?", (gid,))
    dbm.execute("DELETE FROM groups WHERE id=?", (gid,))
    auth.audit("group_delete", f"group_id={gid}")
    return jsonify(ok=True)


@app.post("/api/run")
@auth.login_required
def api_run():
    data = request.get_json(force=True, silent=True) or {}

    # هدف‌ها
    if data.get("all"):
        hosts = [r["hostname"] for r in dbm.query("SELECT hostname FROM clients ORDER BY hostname")]
    else:
        hosts = [h.strip().lower() for h in (data.get("targets") or []) if h and h.strip()]
    hosts = list(dict.fromkeys(hosts))
    if not hosts:
        return jsonify(error="هیچ کلاینتی انتخاب نشده است"), 400
    existing = {r["hostname"] for r in dbm.query("SELECT hostname FROM clients")}
    unknown = [h for h in hosts if h not in existing]
    if unknown:
        return jsonify(error="کلاینت‌های ناموجود در کنسول: " + ", ".join(unknown[:5])), 400

    # منبع دستور: تسک آماده یا دستور سفارشی
    params = data.get("params") or {}
    if data.get("task_id"):
        task = tasks_library.get_task(data["task_id"])
        if not task:
            return jsonify(error="تسک پیدا نشد"), 400
        shell = task["shell"]
        try:
            command = tasks_library.render_command(task, params)
        except ValueError as e:
            return jsonify(error=str(e)), 400
        task_name = task["name"]
        danger = task["danger"]
        timeout = task.get("timeout") or None
    else:
        timeout = None
        command = str(data.get("command") or "").strip()
        shell = data.get("shell") if data.get("shell") in ("powershell", "cmd") else "powershell"
        if not command:
            return jsonify(error="دستور خالی است"), 400
        if len(command) > 20000:
            return jsonify(error="دستور بیش از حد طولانی است (سقف ۲۰هزار کاراکتر)"), 400
        task_name = "دستور سفارشی"
        danger = bool(data.get("danger"))

    need_confirm = bool(data.get("all")) or danger or len(hosts) > 10
    if need_confirm and not data.get("confirm"):
        return jsonify(error="برای این اجرا تأیید لازم است",
                       need_confirm=True), 400

    auth.audit("run", f"[{task_name}] shell={shell} targets={len(hosts)}: "
                      f"{', '.join(hosts[:20])}{' …' if len(hosts) > 20 else ''}")
    eid = executor.start_execution(session.get("username", "-"), task_name, shell, command,
                                   hosts, timeout=timeout)
    return jsonify(execution_id=eid)


@app.get("/api/execution/<int:eid>")
@auth.login_required
def api_execution(eid):
    ex = dbm.query("SELECT * FROM executions WHERE id=?", (eid,))
    if not ex:
        return jsonify(error="یافت نشد"), 404
    targets = dbm.query(
        """SELECT hostname,status,rc,output,error,diag,started_at,finished_at
           FROM execution_targets WHERE execution_id=? ORDER BY id""", (eid,))
    return jsonify(execution=dict(ex[0]), targets=[dict(t) for t in targets])


# ---------- مدیریت تسک‌های آماده (مشاهده: همه‌ی کاربران؛ ویرایش/تست: فقط ادمین) ----------
@app.get("/tasks")
@auth.login_required
def tasks_page():
    return render_template("tasks.html")


@app.get("/api/tasks/all")
@auth.login_required
def api_tasks_all():
    """همه‌ی تسک‌ها (با متن دستور و مخفی‌ها) برای صفحه‌ی مدیریت."""
    tasks = tasks_library.list_tasks(include_hidden=True)
    return jsonify(tasks=tasks, categories=tasks_library.categories_in_use(tasks),
                   is_admin=bool(session.get("is_admin")))


def _task_err(e):
    return jsonify(error=str(e)), 400


@app.post("/api/tasks/save")
@auth.admin_required
def api_tasks_save():
    data = request.get_json(force=True, silent=True) or {}
    try:
        tid, warnings = tasks_library.save_task(data, session.get("username", "-"))
    except ValueError as e:
        return _task_err(e)
    auth.audit("task_save", f"{tid}: {str(data.get('name'))[:80]} (cmd {len(str(data.get('cmd') or ''))} chars)")
    return jsonify(id=tid, warnings=warnings)


@app.post("/api/tasks/hide")
@auth.admin_required
def api_tasks_hide():
    data = request.get_json(force=True, silent=True) or {}
    try:
        tasks_library.set_hidden(str(data.get("id")), bool(data.get("hidden")), session.get("username", "-"))
    except ValueError as e:
        return _task_err(e)
    auth.audit("task_hide", f"{data.get('id')} hidden={bool(data.get('hidden'))}")
    return jsonify(ok=True)


@app.post("/api/tasks/reset")
@auth.admin_required
def api_tasks_reset():
    data = request.get_json(force=True, silent=True) or {}
    try:
        tasks_library.reset_task(str(data.get("id")))
    except ValueError as e:
        return _task_err(e)
    auth.audit("task_reset", str(data.get("id")))
    return jsonify(ok=True)


@app.post("/api/tasks/delete")
@auth.admin_required
def api_tasks_delete():
    data = request.get_json(force=True, silent=True) or {}
    try:
        tasks_library.delete_task(str(data.get("id")))
    except ValueError as e:
        return _task_err(e)
    auth.audit("task_delete", str(data.get("id")))
    return jsonify(ok=True)


@app.post("/api/tasks/history")
@auth.admin_required
def api_tasks_history():
    data = request.get_json(force=True, silent=True) or {}
    return jsonify(versions=tasks_library.history(str(data.get("id"))))


@app.post("/api/tasks/test")
@auth.admin_required
def api_tasks_test():
    """اجرای آزمایشی پیش‌نویس ویرایشگر (ذخیره‌نشده) روی یک کلاینت؛ همگام و تک‌هدف."""
    from console.winrm_client import run_command
    data = request.get_json(force=True, silent=True) or {}
    host = str(data.get("host") or "").strip().lower()
    if not host or not dbm.query("SELECT 1 FROM clients WHERE hostname=?", (host,)):
        return jsonify(error="کلاینت انتخاب‌شده در کنسول وجود ندارد"), 400
    try:
        task, _warn = tasks_library.validate(data.get("task") or {})
        command = tasks_library.render_command(task, data.get("values") or {})
    except ValueError as e:
        return _task_err(e)
    res = run_command(host, task["shell"], command, timeout=task["timeout"] or 120)
    auth.audit("task_test", f"{host}: {task['name'][:80]}")
    return jsonify(ok=res["ok"], rc=res["rc"], output=res["output"], error=res["error"], diag=res["diag"])


# ---------- ترمینال تعاملی PowerShell ----------
TERM_MAX_CMD = 4000   # سقف طول یک خط دستور (محدودیت طول command-line در -EncodedCommand)


def _term_host():
    """نام کلاینت از بدنه‌ی JSON؛ فقط کلاینت‌های ثبت‌شده در کنسول مجازند."""
    data = request.get_json(force=True, silent=True) or {}
    host = (data.get("host") or "").strip().lower()
    if not host or not dbm.query("SELECT 1 FROM clients WHERE hostname=?", (host,)):
        abort(404)
    return host, data


def _log_term(user, host, command, res):
    """هر دستور ترمینال مثل یک اجرای عادی در «تاریخچه» و «لاگ ممیزی» ثبت می‌شود."""
    now = dbm.now()
    # پوشش ما همیشه با کد خروج ۰ تمام می‌شود؛ پس خطای واقعی دستور را از stderr تشخیص می‌دهیم
    ok = bool(res.get("ok")) and not res.get("error")
    eid = dbm.execute(
        "INSERT INTO executions(user,task_name,shell,command,total,done,ok,failed,status,created_at,finished_at)"
        " VALUES(?,?,?,?,1,1,?,?,'completed',?,?)",
        (user, "ترمینال", "powershell", command[:20000], int(ok), int(not ok), now, now))
    dbm.execute(
        "INSERT INTO execution_targets(execution_id,hostname,status,rc,output,error,diag,started_at,finished_at)"
        " VALUES(?,?,?,?,?,?,?,?,?)",
        (eid, host, "ok" if ok else "failed", res.get("rc"),
         (res.get("output") or "")[:config.OUTPUT_LIMIT],
         (res.get("error") or "")[:config.OUTPUT_LIMIT], res.get("diag") or "", now, now))
    auth.audit("term", f"{host}: {command[:300]}")


@app.post("/api/term/exec")
@auth.login_required
def api_term_exec():
    host, data = _term_host()
    command = str(data.get("command") or "")
    if len(command) > TERM_MAX_CMD:
        return jsonify(error=f"دستور بیش از حد طولانی است (سقف {TERM_MAX_CMD} کاراکتر)"), 400
    res = terminal.execute(host, command, cwd=data.get("cwd"))
    if command.strip():
        _log_term(session.get("username", "-"), host, command, res)
    return jsonify(res)


@app.post("/api/term/complete")
@auth.login_required
def api_term_complete():
    host, data = _term_host()
    line = str(data.get("line") or "")[:TERM_MAX_CMD]
    try:
        cursor = max(0, min(int(data.get("cursor", len(line))), len(line)))
    except (TypeError, ValueError):
        cursor = len(line)
    return jsonify(terminal.complete(host, line, cursor, cwd=data.get("cwd")))


# ---------- وضعیت‌سنجی پس‌زمینه ----------
if config.POLL_ENABLED and not config.DEBUG:
    polling.start()
    scheduler.start()

if __name__ == "__main__":
    app.run(host=config.HOST, port=config.PORT, debug=config.DEBUG)
