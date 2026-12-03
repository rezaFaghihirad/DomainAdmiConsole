"""اجرای کنسول: python run.py

پیش‌فرض: سرور تولیدی waitress.
اگر SSL_CERT/SSL_KEY در config.py تنظیم شده باشد، به‌جای waitress از
werkzeug با ssl_context استفاده می‌شود (waitress خودش TLS ندارد).
اگر پورت اصلی اشغال یا توسط ویندوز رزرو شده باشد (WinError 10013/10048)،
به‌صورت خودکار پورت‌های جایگزین امتحان می‌شوند و آدرس نهایی چاپ می‌شود.
"""
import os
import socket
import sys

import config
from app import app

FALLBACK_PORTS = [8444, 8080, 8081, 8888, 9000, 5000, 7000]


def local_ips():
    ips = {"127.0.0.1"}
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if not ip.startswith("169.254."):
                ips.add(ip)
    except OSError:
        pass
    return ", ".join(sorted(ips))


def pick_port():
    """اولین پورت قابل bind از لیست کاندیدها؛ (پورت، جایگزین‌بودن)"""
    for port in [config.PORT] + [p for p in FALLBACK_PORTS if p != config.PORT]:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind((config.HOST, port))
            except OSError as exc:
                print(f"⚠️  پورت {port} قابل استفاده نیست ({exc}) — پورت بعدی…")
            else:
                return port, port != config.PORT
    return None, False


def banner(scheme, port, used_fallback):
    print()
    print("=" * 60)
    print("  کنسول مدیریت ریموت اجرا شد")
    print(f"  پنل روی همین سرور:        {scheme}://127.0.0.1:{port}/setup")
    print(f"  پنل از سیستم‌های دیگر:    {scheme}://<آیپی-سرور>:{port}/setup")
    print(f"  آیپی‌های این سرور: {local_ips()}")
    if used_fallback:
        print(f"  توجه: پورت {config.PORT} در دسترس نبود؛ به‌جای آن از پورت {port} استفاده شد.")
        print("        پورت را در فایروال سرور برای سیستم‌های مجاز باز کنید.")
    print("=" * 60)
    print()


def main():
    if config.DEBUG:
        app.run(host=config.HOST, port=config.PORT, debug=True, use_reloader=False)
        return

    port, used_fallback = pick_port()
    if port is None:
        print(f"[خطا] هیچ‌کدام از پورت‌ها باز نشد. "
              "در config.py مقدار PORT را به یک پورت دیگر تغییر دهید، یا با دستور "
              "«netsh interface ipv4 show excludedportrange protocol=tcp» محدوده‌های رزرو ویندوز را ببینید.")
        sys.exit(1)

    if config.SSL_CERT and config.SSL_KEY:
        if not (os.path.isfile(config.SSL_CERT) and os.path.isfile(config.SSL_KEY)):
            print(f"[خطا] فایل گواهی HTTPS پیدا نشد:")
            print(f"  SSL_CERT = {config.SSL_CERT}")
            print(f"  SSL_KEY  = {config.SSL_KEY}")
            print("فایل‌ها را در مسیر بالا قرار دهید (README بخش ۵) یا SSL_CERT/SSL_KEY "
                  "را در config.py خالی کنید تا موقتاً بدون HTTPS اجرا شود.")
            sys.exit(1)
        from werkzeug.serving import run_simple
        banner("https", port, used_fallback)
        run_simple(config.HOST, port, app, threaded=True,
                   ssl_context=(config.SSL_CERT, config.SSL_KEY))
        return

    from waitress.server import create_server
    print("توجه: بدون HTTPS اجرا می‌شود. برای محیط واقعی SSL_CERT/SSL_KEY را در config.py تنظیم کنید.")
    server = create_server(app, host=config.HOST, port=port, threads=16)
    banner("http", port, used_fallback)
    server.run()


if __name__ == "__main__":
    main()
