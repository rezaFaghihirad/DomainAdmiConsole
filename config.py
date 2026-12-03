"""تنظیمات کنسول مدیریت ریموت — ✅ با مقادیر فایل .env شما پر شده است.

نکته امنیتی: رمز سرویس‌اکانت و SECRET_KEY اکنون داخل همین فایل هستند؛ روی سرور،
دسترسی NTFS این پوشه را فقط به Administrators محدود کنید. در صورت تمایل می‌توانید
رمز را از فایل حذف و به‌جای آن متغیر محیطی DCCONSOLE_AD_PASSWORD را تنظیم کنید.
"""
import os

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# ---------- کلید امنیتی Flask ----------
# ✅ از فایل .env شما (اگر خالی بود، در اولین اجرا کلید تصادفی در data/secret_key ساخته می‌شد)
SECRET_KEY = os.environ.get("DCCONSOLE_SECRET_KEY", "27d3631c61796f53ae1b0b4c18f091b44954307e79121659fa059b3b465e8d88")

# ---------- پنل وب ----------
# ✅ طبق .env: HTTPS اجباری روی 8443 — آدرس عمومی: https://172.22.12.28:8443
PUBLIC_URL = os.environ.get("DCCONSOLE_PUBLIC_URL", "https://172.22.12.28:8443")
HOST = os.environ.get("DCCONSOLE_HOST", "0.0.0.0")
PORT = int(os.environ.get("DCCONSOLE_PORT", "8443"))
DEBUG = os.environ.get("DCCONSOLE_DEBUG", "0") == "1"
SESSION_LIFETIME_MIN = int(os.environ.get("DCCONSOLE_SESSION_MIN", "30"))  # انقضای بی‌کاری سشن
MAX_LOGIN_ATTEMPTS = 8        # حداکثر تلاش ناموفق
LOGIN_WINDOW_SEC = 300        # در بازه ۵ دقیقه برای هر IP

# گواهی HTTPS (طبق .env) — ⚠️ این دو فایل باید واقعاً وجود داشته باشند وگرنه سرور بالا نمی‌آید
# (دستور ساخت گواهی Self-Signed در README بخش ۵)
SSL_CERT = os.environ.get("DCCONSOLE_SSL_CERT", r"C:\mgmt-console\certs\mgmt-server.crt")
SSL_KEY = os.environ.get("DCCONSOLE_SSL_KEY", r"C:\mgmt-console\certs\mgmt-server.key")

# ---------- دیتابیس ----------
DATA_DIR = os.environ.get("DCCONSOLE_DATA_DIR", os.path.join(BASE_DIR, "data"))
DATABASE = os.environ.get("DCCONSOLE_DB_PATH", os.path.join(DATA_DIR, "mgmt.db"))

# ---------- Active Directory (کشف کلاینت‌ها از طریق LDAP) ----------
# ✅ مقادیر از فایل .env شما — NTLM روی 389 (رمز متن‌ساده ارسال نمی‌شود)
AD_SERVER    = os.environ.get("DCCONSOLE_AD_SERVER", "172.22.12.11")
AD_BASE_DN   = os.environ.get("DCCONSOLE_AD_BASE_DN", "DC=smrw,DC=local")
AD_DOMAIN    = os.environ.get("DCCONSOLE_AD_DOMAIN", "SMRW0")           # NetBIOS domain — ⚠ واقعی SMRW0 است نه SMRW
# حساب فقط‌خواندنی برای کشف (Domain User معمولی) — فرمت UPN برای هم LDAP و هم NTLM امن‌ترین است
AD_USER      = os.environ.get("DCCONSOLE_AD_USER", "svc-mgmt@smrw.local")
AD_PASSWORD  = os.environ.get("DCCONSOLE_AD_PASSWORD", "Y0ur!Str0ngPass")
# فقط کانتینر Computers کشف شود (طبق .env) — خالی کنید اگر کل دامین بخواهید،
# یا OU دیگری بدهید مثل "OU=Workstations,DC=smrw,DC=local"
AD_FILTER_DN = os.environ.get("DCCONSOLE_AD_FILTER_DN", "CN=Computers,DC=smrw,DC=local")
# گروه AD که اعضای آن مجاز به مدیریت از طریق پنل هستند (برای ارجاع؛ در نسخه‌ی فعلی
# ورود به پنل با ادمین محلی + 2FA است که در /setup ساخته می‌شود)
WEB_ADMIN_GROUP_DN = os.environ.get("DCCONSOLE_WEB_ADMIN_GROUP_DN",
                                   "CN=Web-Console-Admins,CN=Users,DC=smrw,DC=local")

# ---------- WinRM (اجرای دستور روی کلاینت‌ها) ----------
WINRM_SCHEME     = os.environ.get("DCCONSOLE_WINRM_SCHEME", "http")     # http (5985) یا https (5986)
WINRM_PORT       = int(os.environ.get("DCCONSOLE_WINRM_PORT", "5985"))
WINRM_TRANSPORT  = os.environ.get("DCCONSOLE_WINRM_TRANSPORT", "ntlm")  # ntlm یا kerberos
WINRM_USER       = os.environ.get("DCCONSOLE_WINRM_USER", AD_USER)
WINRM_PASSWORD   = os.environ.get("DCCONSOLE_WINRM_PASSWORD", AD_PASSWORD)
WINRM_TIMEOUT    = int(os.environ.get("DCCONSOLE_WINRM_TIMEOUT", "60"))  # ثانیه برای هر دستور
WINRM_CERT_VALIDATION = os.environ.get("DCCONSOLE_WINRM_CERT_VALIDATION", "ignore")

# ---------- وضعیت‌سنجی پس‌زمینه (Polling) ----------
POLL_INTERVAL = int(os.environ.get("DCCONSOLE_POLL_INTERVAL", "60"))     # ثانیه
POLL_WORKERS  = int(os.environ.get("DCCONSOLE_POLL_WORKERS", "20"))
POLL_ENABLED  = os.environ.get("DCCONSOLE_POLLING", "on").lower() != "off"

# ---------- اجرای موازی تسک‌ها ----------
EXEC_WORKERS = int(os.environ.get("DCCONSOLE_EXEC_WORKERS", "20"))
OUTPUT_LIMIT = 65536   # سقف ذخیره خروجی هر کلاینت (بایت)
