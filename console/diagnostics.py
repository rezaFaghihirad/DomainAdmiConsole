"""تبدیل خطای اتصال/اجرای WinRM به تشخیص فارسی + راه‌حل پیشنهادی.

این ماژول به «کلاینت‌های مشکل‌دار» در داشبورد و به خروجی هر اجرا، توضیح
علت و گام رفع اشکال می‌دهد.
"""
import re

ITEMS = [
    dict(
        id="timeout",
        rx=r"timed?\s*out|timeout|readtimeout|operation timed out",
        title="عدم پاسخ کلاینت در مهلت تعیین‌شده",
        cause="سرویس WinRM روی کلاینت خاموش است، سیستم خاموش/خارج از شبکه است، یا فایروال پورت 5985 را مسدود کرده است.",
        fix="GPO فعال‌سازی WinRM را اعمال کنید (README بخش GPO)؛ قانون فایروال «WinRM-Console-In» برای پورت TCP 5985 از سمت سرور کنسول باز شود؛ با دستور Test-NetConnection <client> -Port 5985 از سرور کنسول بررسی کنید.",
    ),
    dict(
        id="refused",
        rx=r"refused|unreachable|10061|10060|0x800706ba|actively|connection aborted",
        title="اتصال توسط کلاینت رد شد",
        cause="سرویس WS-Management روی کلاینت اجرا نمی‌شود یا پورت 5985 بسته است.",
        fix="روی کلاینت اجرا کنید: Enable-PSRemoting -Force سپس Set-Service WinRM -StartupType Automatic؛ قانون فایروال پورت 5985 را برقرار کنید (اسکریپت scripts/enable_winrm_client.ps1).",
    ),
    dict(
        id="auth",
        rx=r"401|unauthorized|access is denied|logon failure|authentication|credentials|unknown user",
        title="خطای احراز هویت",
        cause="نام کاربری/رمز سرویس‌اکانت اشتباه است یا این اکانت اجازه‌ی ورود مدیریتی روی کلاینت ندارد.",
        fix="اعتبار DCCONSOLE_WINRM_USER/DCCONSOLE_WINRM_PASSWORD را بررسی کنید؛ اکانت سرویس باید در گروه Administrators محلی کلاینت‌ها باشد (GPO Restricted Groups). اگر از اکانت غیر Domain Admin استفاده می‌کنید، بخش LocalAccountTokenFilterPolicy در README را بخوانید.",
    ),
    dict(
        id="dns",
        rx=r"failed to resolve|name or service not known|no such host|getaddrinfo|name resolution|temporary failure",
        title="نام کلاینت در شبکه resolve نشد",
        cause="DNS رکورد این کلاینت را ندارد یا کلاینت خاموش/خارج از شبکه است.",
        fix="رکورد A کلاینت را در DNS بررسی کنید؛ روی کلاینت ipconfig /registerdns اجرا کنید؛ ترجیحاً FQDN کامل (مثل pc01.smrw.local) در کنسول ثبت شود.",
    ),
    dict(
        id="winrm_cfg",
        rx=r"ws-man|wsman|soap fault|bad request|400 |not found|forbidden|destination",
        title="سرویس WinRM پاسخ غیرمنتظره داد",
        cause="WinRM فعال است ولی پیکربندی Listener/احراز هویت ناقص است یا مسیر /wsman فیلتر می‌شود.",
        fix="تسک آماده «وضعیت WinRM» را روی کلاینت (محلی) اجرا کنید؛ خروجی winrm enumerate winrm/config/listener را بررسی کنید؛ نیازی به Basic/AllowUnencrypted نیست — Negotiate کافی است.",
    ),
    dict(
        id="tls",
        rx=r"ssl|certificate|https|proxy|handshake",
        title="خطای TLS یا پروکسی",
        cause="گواهی HTTPS کلاینت اعتبارسنجی نمی‌شود یا پروکسی روی سرور کنسول مزاحم اتصال مستقیم است.",
        fix="برای شروع از HTTP پورت 5985 استفاده کنید (پیش‌فرض). برای HTTPS، گواهی کلاینت‌ها را به Trust Store سرور اضافه کنید یا موقتاً DCCONSOLE_WINRM_CERT_VALIDATION=ignore بگذارید. پروکسی سیستم را برای نام‌های داخلی bypass کنید.",
    ),
]

GENERIC = dict(
    id="generic",
    title="خطای نامشخص در اجرا",
    cause="خروجی خطای کامل را در جزئیات همان اجرا ببینید.",
    fix="اگر خطا تکرار شد، متن کامل خطا را از صفحه‌ی تاریخچه بردارید و بر اساس آن اقدام کنید.",
)


def diagnose(text):
    """متن خطا را می‌گیرد و dict {id,title,cause,fix} برمی‌گرداند؛ اگر خطا شناخته نشد None."""
    if not text:
        return None
    t = str(text).lower()
    for item in ITEMS:
        if re.search(item["rx"], t):
            return dict(id=item["id"], title=item["title"],
                        cause=item["cause"], fix=item["fix"])
    return None
