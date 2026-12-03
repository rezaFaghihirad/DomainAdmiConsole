"""تست مستقل اتصال LDAP به Active Directory — بدون نیاز به پنل.

کاربرد (در پوشه‌ی کنسول، پس از نصب venv):
    venv\\Scripts\\python.exe scripts\\test_ldap.py

کار می‌کند: رمز سرویس‌اکانت را می‌پرسد (در تاریخچه‌ی CMD ذخیره نمی‌شود)، با هر دو
فرمت NetBIOS (SMRW\\svc-mgmt) و UPN (svc-mgmt@smrw.local) bind می‌گیرد، و در صورت
موفقیت یک جستجوی آزمایشی کامپیوترهای دامین هم انجام می‌دهد و تعداد را نشان می‌دهد.

نکته: هر تلاش ناموفق یک bad-pwd در AD ثبت می‌کند؛ اگر سیاست قفل اکانت سخت‌گیرانه
است، اول وجود اکانت را روی DC چک کنید (Get-ADUser) بعد تست را اجرا کنید.
"""
import getpass
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config  # noqa: E402


def main():
    try:
        from ldap3 import Connection, Server, SUBTREE
    except ImportError:
        print("ldap3 نصب نیست — ابتدا install_and_run.bat را اجرا کنید.")
        sys.exit(1)

    print(f"سرور AD : {config.AD_SERVER}   (پورت 389)")
    print(f"Base DN : {config.AD_BASE_DN}")
    try:
        pwd = getpass.getpass(f"رمز {config.AD_USER}: ")
    except EOFError:
        print("\nرمزی دریافت نشد — این اسکریپت را در یک CMD باز به‌صورت دستی اجرا کنید.")
        sys.exit(1)
    if not pwd:
        print("رمز خالی است.")
        sys.exit(1)

    sam = config.AD_USER.split("\\")[-1]
    dom = ".".join(p.strip()[3:] for p in (config.AD_BASE_DN or "").split(",")
                   if p.strip().upper().startswith("DC="))
    forms = [config.AD_USER]
    upn = f"{sam}@{dom}" if dom else None
    if upn and upn.lower() != config.AD_USER.lower():
        forms.append(upn)

    server = None
    conn = None
    for user in forms:
        print(f"==> bind با {user} …")
        try:
            server = Server(config.AD_SERVER, connect_timeout=8)  # بعد از هر شکست باید تازه ساخته شود
            conn = Connection(server, user=user, password=pwd, auto_bind=True, receive_timeout=20)
        except Exception as exc:
            print(f"    ✗ ناموفق: {exc}")
            if "invalidcredentials" in str(exc).lower():
                print("      → رمز اشتباه است، یا اکانت وجود ندارد / غیرفعال است / باید رمزش را عوض کند.")
            elif any(k in str(exc).lower() for k in ("timed out", "unreachable", "refused", "socket", "connection")):
                print(f"      → اصلاً به {config.AD_SERVER} وصل نشد. روی سرور کنسول بزنید: "
                      f"Test-NetConnection {config.AD_SERVER} -Port 389")
            conn = None
        else:
            print(f"    ✅ bind موفق — whoami: {conn.extend.standard.who_am_i()}")
            break

    if conn is None:
        print("\n[نتیجه] هیچ فرمتی قبول نشد. روی DC (PowerShell) بزنید:")
        print(f"  Get-ADUser {sam} -Properties Enabled,PasswordExpired,PasswordNeverExpires,LockedOut")
        print("اگر وجود ندارد، بسازید (رمز باید دقیقاً همان AD_PASSWORD در config.py باشد):")
        print(f'  New-ADUser -Name "{sam}" -SamAccountName "{sam}" -UserPrincipalName "{sam}@{dom}" '
              f'-AccountPassword (Read-Host -AsSecureString "رمز") -Enabled $true -PasswordNeverExpires $true '
              f'-CannotChangePassword $true')
        print("اگر رمز را عوض کردید: AD_PASSWORD را در config.py به‌روز کنید و کنسول را ری‌استارت کنید.")
        sys.exit(1)

    base = config.AD_FILTER_DN or config.AD_BASE_DN
    conn.search(base, "(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))",
                search_scope=SUBTREE, attributes=["dNSHostName"])
    n = len(conn.entries)
    print(f"\n✅ جستجوی کامپیوترهای فعال در «{base}»: {n} مورد")
    for e in conn.entries[:10]:
        print("   -", (e.dNSHostName.value or e.entry_dn).strip())
    if n > 10:
        print(f"   … و {n - 10} مورد دیگر")
    conn.unbind()
    if n == 0 and config.AD_FILTER_DN:
        print("⚠️ صفر مورد! اگر کامپیوترها در OU دیگری هستند، AD_FILTER_DN را خالی کنید تا کل دامین جستجو شود.")
    print("\nاگر این تست موفق بود ولی کشف در پنل خطا می‌دهد: کنسول را ببندید و دوباره اجرا کنید "
          "(تغییرات config.py فقط با ری‌استارت خوانده می‌شود).")


if __name__ == "__main__":
    main()
