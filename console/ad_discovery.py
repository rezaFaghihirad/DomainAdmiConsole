"""کشف خودکار کلاینت‌ها از Active Directory از طریق LDAP.

کامپیوترهای فعال دامین (غیرغیرفعال) را می‌خواند و در جدول clients ثبت/به‌روزرسانی
می‌کند. OU هر کامپیوتر هم ذخیره می‌شود تا در داشبورد بتوان بر اساس OU انتخاب کرد.
"""
import config
from . import database as db


def _ou_from_dn(dn):
    """از DN فقط زنجیره‌ی OU را برمی‌گرداند: OU=Wks,OU=Corp,DC=x → Corp/Wks"""
    parts = []
    for chunk in (dn or "").split(","):
        chunk = chunk.strip()
        if chunk.upper().startswith("OU="):
            parts.append(chunk[3:])
    return "/".join(reversed(parts))


def _human_ldap_error(exc):
    """خطاهای خام ldap3 را به تشخیص فارسی قابل‌اقدام تبدیل می‌کند."""
    s = str(exc).lower()
    if "invalidcredentials" in s:
        return ("اعتبارنامه‌ی سرویس‌اکانت رد شد (invalidCredentials) — سرور AD در دسترس است ولی "
                "اکانت/رمز قبول نمی‌شود. به ترتیب چک کنید: ۱) اکانت وجود دارد؟ روی DC: "
                "Get-ADUser " + config.AD_USER.split(chr(92))[-1] + " -Properties Enabled,PasswordExpired "
                "۲) رمز آن دقیقاً با AD_PASSWORD در config.py یکی است؟ ۳) اکانت Enabled است و "
                "«تغییر رمز در اولین ورود» ندارد؟ ۴) با scripts\\test_ldap.py تست مستقل بگیرید. "
                "پس از هر تغییر در config.py، کنسول را ری‌استارت کنید.")
    if any(k in s for k in ("timed out", "timeout", "unreachable", "refused", "socket", "connection")):
        return ("اتصال به سرور AD برقرار نشد — از سرور کنسول بزنید: "
                f"Test-NetConnection {config.AD_SERVER} -Port 389 (فایروال/مسیر شبکه را چک کنید).")
    if "getaddrinfo" in s or "name or service" in s or "dns" in s:
        return "نام سرور AD resolve نشد — در config.py از IP استفاده کنید."
    return str(exc)


def discover():
    """کشف کامپیوترهای دامین. خروجی: (added, updated, total)"""
    try:
        from ldap3 import Connection, Server, SUBTREE
    except ImportError:
        raise RuntimeError("ldap3 نصب نیست — pip install ldap3")

    if not config.AD_PASSWORD:
        raise RuntimeError(
            "رمز سرویس‌اکانت تنظیم نشده — متغیر محیطی DCCONSOLE_AD_PASSWORD یا فیلد AD_PASSWORD در config.py")

    server = Server(config.AD_SERVER, connect_timeout=8)
    try:
        conn = Connection(server, user=config.AD_USER, password=config.AD_PASSWORD,
                          auto_bind=True, receive_timeout=20)
    except Exception as exc:
        raise RuntimeError(_human_ldap_error(exc)) from exc
    try:
        base = config.AD_FILTER_DN or config.AD_BASE_DN
        conn.search(
            base,
            "(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
            search_scope=SUBTREE,
            attributes=["dNSHostName", "name", "operatingSystem",
                        "operatingSystemVersion", "description"],
        )
        added = updated = 0
        now = db.now()
        for entry in conn.entries:
            dns = (entry.dNSHostName.value or "").strip().lower()
            name = (entry.name.value or "").strip().lower()
            hostname = dns or name
            if not hostname:
                continue
            ou = _ou_from_dn(entry.entry_dn)
            os_name = entry.operatingSystem.value or ""
            os_ver = entry.operatingSystemVersion.value or ""
            desc = entry.description.value or ""
            row = db.thread_query("SELECT id FROM clients WHERE hostname=?", (hostname,))
            if row:
                db.thread_execute(
                    "UPDATE clients SET os=COALESCE(NULLIF(?,''),os), os_ver=?, description=?, ou=?, updated_at=? WHERE id=?",
                    (os_name, os_ver, desc, ou, now, row[0]["id"]))
                updated += 1
            else:
                db.thread_execute(
                    "INSERT INTO clients(hostname,os,os_ver,description,ou,status,updated_at)"
                    " VALUES(?,?,?,?,?,'unknown',?)",
                    (hostname, os_name, os_ver, desc, ou, now))
                added += 1
        return added, updated, len(conn.entries)
    finally:
        conn.unbind()
