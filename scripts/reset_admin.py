"""بازیابی دسترسی ادمین پنل — وقتی QR دومرحله‌ای بعد از setup گم شده است.

کاربرد:
    venv\\Scripts\\python.exe scripts\\reset_admin.py
یا دوبار کلیک روی reset_admin.bat

کار آن: حذف همه‌ی کاربران پنل از دیتابیس تا صفحه‌ی /setup دوباره باز شود و
بتوانید ادمین را از نو بسازید و این بار QR را در اپ Authenticator اسکن کنید.
کلاینت‌ها، گروه‌ها، تسک‌ها و تاریخچه دست‌نخورده می‌مانند.
قبل از اجرا، سرور را با Ctrl+C متوقف کنید.
"""
import os
import sqlite3
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import config  # noqa: E402


def main():
    print(f"دیتابیس: {config.DATABASE}")
    if not os.path.isfile(config.DATABASE):
        print("دیتابیس هنوز ساخته نشده — نیازی به ریست نیست؛ مستقیم /setup را باز کنید.")
        return
    answer = input("همه‌ی کاربران پنل حذف شوند؟ برای تأیید بنویسید yes: ").strip().lower()
    if answer != "yes":
        print("انصراف — هیچ تغییری اعمال نشد.")
        return
    con = sqlite3.connect(config.DATABASE)
    try:
        n = con.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        con.execute("DELETE FROM users")
        con.commit()
    finally:
        con.close()
    print(f"✅ {n} کاربر حذف شد. حالا:")
    print("   ۱) سرور را دوباره اجرا کنید (install_and_run.bat)")
    print("   ۲) در مرورگر /setup را باز کنید و ادمین را بسازید")
    print("   ۳) همین بار QR را با اپ Google/Microsoft Authenticator اسکن کنید")
    print("      (یا کلید متنی زیر QR را دستی در اپ وارد کنید) و صفحه را نبندید")
    print("   ۴) در صفحه‌ی ورود: نام کاربری + رمز + کد ۶ رقمی فعلیِ اپ")


if __name__ == "__main__":
    main()
