"""کتابخانه‌ی تسک‌های آماده: تسک‌های داخلی + ویرایش‌ها/تسک‌های سفارشی در دیتابیس.

• تسک‌های داخلی در tasks_data.py و tasks_data_ops.py هستند و هرگز دست‌کاری نمی‌شوند.
• ویرایش یک تسک داخلی، یک ردیف «override» در جدول task_overrides می‌سازد؛ با
  «بازگردانی پیش‌فرض» آن ردیف پاک می‌شود و تسک اصلی برمی‌گردد.
• تسک سفارشی (custom_xxxx) فقط در دیتابیس است.
• قبل از هر ذخیره، نسخه‌ی قبلی در task_history می‌ماند تا قابل بازگشت باشد.

جایگاه پارامترها: %%NAME%% (جایگذاری یک‌مرحله‌ای؛ مقدار یک پارامتر هرگز دوباره پردازش نمی‌شود).
هر تسک: id, name, cat, shell, danger, desc, cmd, params, timeout (+ builtin/modified/hidden).
"""
import base64
import json
import re
import secrets

from . import database as db, winrm_client
from .tasks_data import CATEGORIES, TASKS as _T1
from .tasks_data_ops import TASKS as _T2

SHELLS = ("powershell", "cmd")
KEEP_HISTORY = 15
KEY_RE = re.compile(r"[A-Z][A-Z0-9_]{0,19}")
PLACEHOLDER_RE = re.compile(r"%%([A-Z][A-Z0-9_]*)%%")
# اگر تسکِ CMD برای پارامتر pattern نداشته باشد، فقط این کاراکترهای بی‌خطر مجازند
CMD_SAFE_RE = r"[\w .:,\\\-]*"

BUILTIN = {}
for _t in _T1 + _T2:
    assert _t["id"] not in BUILTIN, "id تکراری: " + _t["id"]
    BUILTIN[_t["id"]] = _t
BUILTIN_IDS = list(BUILTIN)

_FIELDS = ("name", "cat", "shell", "danger", "desc", "cmd", "params", "timeout")


# ---------- ابزارهای داخلی ----------
def _loads(s, default):
    try:
        v = json.loads(s) if s else default
        return v if isinstance(v, type(default)) else default
    except ValueError:
        return default


def _row_to_task(r):
    return dict(id=r["id"], name=r["name"], cat=r["cat"], shell=r["shell"],
                danger=bool(r["danger"]), desc=r["descr"] or "", cmd=r["cmd"],
                params=_loads(r["params"], []), timeout=int(r["timeout"] or 0))


def _same(a, b):
    return all(a.get(f) == b.get(f) for f in _FIELDS)


def _overrides():
    return {r["id"]: r for r in db.thread_query("SELECT * FROM task_overrides")}


def _build(tid, row):
    """تسک مؤثر = override در دیتابیس (اگر باشد) وگرنه نسخه‌ی داخلی."""
    base = BUILTIN.get(tid)
    if row is not None:
        t = _row_to_task(row)
        t["hidden"] = bool(row["hidden"])
    else:
        t = dict(base)
        t["hidden"] = False
    t["builtin"] = base is not None
    t["modified"] = bool(base) and not _same(t, base)
    return t


# ---------- خواندن ----------
def list_tasks(include_hidden=False):
    ov = _overrides()
    out = [_build(tid, ov.get(tid)) for tid in BUILTIN_IDS]
    out += [_build(tid, r) for tid, r in ov.items() if tid not in BUILTIN]
    return out if include_hidden else [t for t in out if not t["hidden"]]


def get_task(task_id, include_hidden=False):
    """تسک قابل‌اجرا؛ تسک مخفی‌شده اجرا نمی‌شود."""
    task_id = str(task_id)
    rows = db.thread_query("SELECT * FROM task_overrides WHERE id=?", (task_id,))
    if task_id not in BUILTIN and not rows:
        return None
    t = _build(task_id, rows[0] if rows else None)
    return t if (include_hidden or not t["hidden"]) else None


def categories_in_use(tasks):
    cats = list(CATEGORIES)
    for t in tasks:
        if t["cat"] not in cats:
            cats.append(t["cat"])
    return cats


def grouped(include_hidden=False):
    """تسک‌ها به تفکیک دسته (ترتیب CATEGORIES، سپس دسته‌های سفارشی)."""
    tasks = list_tasks(include_hidden)
    out = {}
    for cat in categories_in_use(tasks):
        items = [t for t in tasks if t["cat"] == cat]
        if items:
            out[cat] = items
    return out


# ---------- اعتبارسنجی و جایگذاری پارامتر ----------
def _unsafe(val):
    return "'" in val or "`" in val or "\n" in val or "\r" in val


def check_value(task, p, val):
    """مقدار یک پارامتر را اعتبارسنجی می‌کند و مقدار تمیز را برمی‌گرداند."""
    val = str(val if val is not None else "").strip()
    if val.lower() in ("none", "null"):
        val = ""
    label = p.get("label") or p["key"]
    if _unsafe(val):
        raise ValueError(f"پارامتر «{label}» کاراکتر غیرمجاز دارد (' یا ` یا خط جدید)")
    if p.get("required") and not val:
        raise ValueError(f"پارامتر «{label}» الزامی است")
    pat = p.get("pattern") or (CMD_SAFE_RE if task.get("shell") == "cmd" else None)
    if val and pat and not re.fullmatch(pat, val):
        raise ValueError(f"مقدار پارامتر «{label}» معتبر نیست")
    return val


def render_command(task, params):
    """جای‌گذاری پارامترها در اسکریپت تسک؛ پارامتر نامعتبر → ValueError."""
    params = params or {}
    values = {}
    for p in task.get("params", []):
        values[p["key"]] = check_value(task, p, params.get(p["key"], p.get("default", "")))
    return PLACEHOLDER_RE.sub(lambda m: values.get(m.group(1), m.group(0)), task["cmd"]).strip()


def fits_commandline(shell, cmd):
    """آیا دستور (پس از جای‌گذاری پارامتر) روی خط فرمان WinRM جا می‌شود؟ (اسکریپت بلند خودکار فشرده می‌شود)"""
    return winrm_client.command_fits(shell, cmd)


def normalize_params(raw):
    """لیست پارامترها را اعتبارسنجی/تمیز می‌کند."""
    if not isinstance(raw, list):
        raise ValueError("فرمت پارامترها نامعتبر است")
    if len(raw) > 10:
        raise ValueError("حداکثر ۱۰ پارامتر مجاز است")
    out, seen = [], set()
    for p in raw:
        if not isinstance(p, dict):
            raise ValueError("فرمت پارامترها نامعتبر است")
        key = str(p.get("key") or "").strip().upper()
        if not KEY_RE.fullmatch(key):
            raise ValueError(f"کلید پارامتر «{key}» نامعتبر است (فقط A-Z و 0-9 و _، حداکثر ۲۰ کاراکتر)")
        if key in seen:
            raise ValueError(f"کلید پارامتر «{key}» تکراری است")
        seen.add(key)
        label = str(p.get("label") or key).strip()[:100]
        default = str(p.get("default") or "").strip()
        if len(default) > 200:
            raise ValueError(f"مقدار پیش‌فرض «{key}» بیش از حد طولانی است")
        item = dict(key=key, label=label, default=default)
        pat = str(p.get("pattern") or "").strip()
        if pat:
            if len(pat) > 200:
                raise ValueError(f"pattern پارامتر «{key}» بیش از حد طولانی است")
            try:
                re.compile(pat)
            except re.error as e:
                raise ValueError(f"pattern پارامتر «{key}» معتبر نیست: {e}")
            item["pattern"] = pat
        if p.get("required"):
            item["required"] = True
        out.append(item)
    return out


def validate(data):
    """ورودی ویرایشگر → (تسک تمیز، لیست هشدارها) یا ValueError با پیام فارسی."""
    name = str(data.get("name") or "").strip()
    cat = str(data.get("cat") or "").strip()
    shell = data.get("shell")
    desc = str(data.get("desc") or "").strip()
    cmd = str(data.get("cmd") or "").replace("\r\n", "\n").strip()
    if not name or len(name) > 100:
        raise ValueError("نام تسک الزامی است (حداکثر ۱۰۰ کاراکتر)")
    if not cat or len(cat) > 40:
        raise ValueError("دسته الزامی است (حداکثر ۴۰ کاراکتر)")
    if shell not in SHELLS:
        raise ValueError("Shell باید powershell یا cmd باشد")
    if len(desc) > 500:
        raise ValueError("توضیح بیش از ۵۰۰ کاراکتر است")
    if not cmd:
        raise ValueError("متن دستور خالی است")
    try:
        timeout = int(data.get("timeout") or 0)
    except (TypeError, ValueError):
        raise ValueError("timeout باید عدد باشد")
    if not 0 <= timeout <= 900:
        raise ValueError("timeout باید بین ۰ تا ۹۰۰ ثانیه باشد (۰ = پیش‌فرض)")
    params = normalize_params(data.get("params") or [])
    for p in params:
        if p["default"]:
            check_value(dict(shell=shell), p, p["default"])   # پیش‌فرض باید خودش معتبر باشد
    if not fits_commandline(shell, cmd):
        raise ValueError("دستور بیش از حد طولانی است (حتی پس از فشرده‌سازی از محدودیت خط فرمان ویندوز بیشتر است)؛ "
                         "آن را کوتاه کنید یا به چند تسک تقسیم کنید")
    used = set(PLACEHOLDER_RE.findall(cmd))
    defined = {p["key"] for p in params}
    undefined = sorted(used - defined)
    if undefined:
        raise ValueError("در دستور از پارامتر تعریف‌نشده استفاده شده: " +
                         ", ".join(f"%%{k}%%" for k in undefined))
    warnings = [f"پارامتر {k} تعریف شده ولی در دستور استفاده نشده است" for k in sorted(defined - used)]
    return dict(name=name, cat=cat, shell=shell, danger=bool(data.get("danger")), desc=desc,
                cmd=cmd, params=params, timeout=timeout), warnings


# ---------- نوشتن (فقط ادمین؛ کنترل دسترسی در app.py) ----------
def _write(tid, t, hidden, user):
    db.thread_execute(
        """INSERT INTO task_overrides(id,name,cat,shell,danger,descr,cmd,params,timeout,hidden,builtin,updated_by,updated_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
           ON CONFLICT(id) DO UPDATE SET name=excluded.name,cat=excluded.cat,shell=excluded.shell,
             danger=excluded.danger,descr=excluded.descr,cmd=excluded.cmd,params=excluded.params,
             timeout=excluded.timeout,hidden=excluded.hidden,builtin=excluded.builtin,
             updated_by=excluded.updated_by,updated_at=excluded.updated_at""",
        (tid, t["name"], t["cat"], t["shell"], int(t["danger"]), t["desc"], t["cmd"],
         json.dumps(t["params"], ensure_ascii=False), int(t["timeout"] or 0), int(hidden),
         1 if tid in BUILTIN else 0, user, db.now()))


def _hist_task(r):
    return _row_to_task(dict(r, id=r["task_id"]))


def _remember(old, user):
    """نسخه‌ی قبلی را در تاریخچه نگه می‌دارد (اگر با آخرین نسخه‌ی ثبت‌شده فرق دارد)."""
    last = db.thread_query("SELECT * FROM task_history WHERE task_id=? ORDER BY id DESC LIMIT 1", (old["id"],))
    if last and _same(_hist_task(last[0]), old):
        return
    db.thread_execute(
        """INSERT INTO task_history(task_id,name,cat,shell,danger,descr,cmd,params,timeout,changed_by,changed_at)
           VALUES(?,?,?,?,?,?,?,?,?,?,?)""",
        (old["id"], old["name"], old["cat"], old["shell"], int(old["danger"]), old["desc"], old["cmd"],
         json.dumps(old["params"], ensure_ascii=False), int(old["timeout"] or 0), user, db.now()))
    db.thread_execute(
        "DELETE FROM task_history WHERE task_id=? AND id NOT IN "
        "(SELECT id FROM task_history WHERE task_id=? ORDER BY id DESC LIMIT ?)",
        (old["id"], old["id"], KEEP_HISTORY))


def save_task(data, user):
    """ایجاد/ویرایش. خروجی: (id، هشدارها)."""
    clean, warnings = validate(data)
    tid = str(data.get("id") or "").strip()
    if tid:
        old = get_task(tid, include_hidden=True)
        if not old:
            raise ValueError("تسک پیدا نشد")
        _remember(old, user)
        hidden = old["hidden"]
    else:
        tid, hidden = "custom_" + secrets.token_hex(4), False
    _write(tid, clean, hidden, user)
    return tid, warnings


def set_hidden(tid, hidden, user):
    t = get_task(tid, include_hidden=True)
    if not t:
        raise ValueError("تسک پیدا نشد")
    _write(tid, t, bool(hidden), user)


def reset_task(tid):
    """بازگشت تسک داخلی به نسخه‌ی اصلی (حذف override و رفع مخفی‌بودن)."""
    if tid not in BUILTIN:
        raise ValueError("فقط تسک‌های داخلی قابل بازگردانی‌اند")
    db.thread_execute("DELETE FROM task_overrides WHERE id=?", (tid,))


def delete_task(tid):
    if tid in BUILTIN:
        raise ValueError("تسک داخلی حذف نمی‌شود؛ می‌توانید آن را مخفی کنید")
    if not db.thread_query("SELECT 1 FROM task_overrides WHERE id=?", (tid,)):
        raise ValueError("تسک پیدا نشد")
    db.thread_execute("DELETE FROM task_overrides WHERE id=?", (tid,))
    db.thread_execute("DELETE FROM task_history WHERE task_id=?", (tid,))


def history(tid):
    """نسخه‌های قبلی یک تسک (جدیدترین اول)، به‌علاوه‌ی نسخه‌ی اصلی داخلی."""
    out = []
    for r in db.thread_query("SELECT * FROM task_history WHERE task_id=? ORDER BY id DESC", (tid,)):
        out.append(dict(label=f"{r['changed_at']} — {r['changed_by']}", task=_hist_task(r)))
    if tid in BUILTIN:
        out.append(dict(label="نسخه‌ی اصلی (داخلی)", task=dict(BUILTIN[tid])))
    return out
