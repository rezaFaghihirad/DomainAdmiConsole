"""احراز هویت پنل: کاربران، رمز عبور، ورود دومرحله‌ای TOTP، توکن CSRF،
محدودسازی تلاش ناموفق ورود و لاگ ممیزی."""
import secrets
import time
from collections import defaultdict, deque
from functools import wraps

import pyotp
from flask import abort, redirect, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import config
from . import database as db

# تلاش‌های ناموفق ورود به تفکیک IP (در حافظه)
_failures = defaultdict(deque)


# ---------- رمز عبور و TOTP ----------
def hash_password(password):
    return generate_password_hash(password)


def check_password(password_hash, password):
    return check_password_hash(password_hash, password)


def new_totp_secret():
    return pyotp.random_base32()


def provisioning_uri(username, secret):
    return pyotp.totp.TOTP(secret).provisioning_uri(
        name=username, issuer_name="Domain Admin Console")


def verify_totp(secret, code):
    if not code:
        return False
    code = str(code).strip().replace(" ", "")
    return pyotp.totp.TOTP(secret).verify(code, valid_window=1)


# ---------- CSRF ----------
def csrf_token():
    if "_csrf" not in session:
        session["_csrf"] = secrets.token_hex(16)
    return session["_csrf"]


def csrf_valid():
    token = request.form.get("csrf_token") or request.headers.get("X-CSRFToken") or ""
    return bool(token) and secrets.compare_digest(token, session.get("_csrf", ""))


# ---------- کاربران ----------
def get_user_by_username(username):
    rows = db.query("SELECT * FROM users WHERE username=?", (username,))
    return rows[0] if rows else None


def get_user(uid):
    rows = db.query("SELECT * FROM users WHERE id=?", (uid,))
    return rows[0] if rows else None


def create_user(username, password, is_admin=False):
    uid = db.execute(
        "INSERT INTO users(username,password_hash,totp_secret,is_admin,active,created_at)"
        " VALUES(?,?,?,?,1,?)",
        (username, hash_password(password), new_totp_secret(),
         1 if is_admin else 0, db.now()))
    return get_user(uid)


def count_users():
    return db.query("SELECT COUNT(*) AS n FROM users")[0]["n"]


def login_user_row(user):
    session.clear()
    session["uid"] = user["id"]
    session["username"] = user["username"]
    session["is_admin"] = bool(user["is_admin"])
    session["_last"] = time.time()
    session.permanent = True
    db.execute("UPDATE users SET last_login=? WHERE id=?", (db.now(), user["id"]))


# ---------- لاگ ممیزی ----------
def audit(action, details="", user=None):
    try:
        db.execute(
            "INSERT INTO audit_log(user,action,details,ip,created_at) VALUES(?,?,?,?,?)",
            (user or session.get("username") or "-", action,
             str(details)[:4000], request.remote_addr or "-", db.now()))
    except Exception:
        pass  # لاگ هرگز نباید جریان اصلی را بشکند


# ---------- دکوراتورها ----------
def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if "uid" not in session:
            if request.path.startswith("/api/"):
                abort(401)
            return redirect(url_for("login", next=request.path))
        return fn(*args, **kwargs)
    return wrapper


def admin_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if not session.get("is_admin"):
            abort(403)
        return fn(*args, **kwargs)
    return wrapper


# ---------- محدودسازی تلاش ناموفق ----------
def ip_blocked():
    dq = _failures.get(request.remote_addr)
    if not dq:
        return False
    t = time.time()
    while dq and t - dq[0] > config.LOGIN_WINDOW_SEC:
        dq.popleft()
    return len(dq) >= config.MAX_LOGIN_ATTEMPTS


def record_fail():
    _failures[request.remote_addr].append(time.time())


def clear_fails():
    _failures.pop(request.remote_addr, None)
