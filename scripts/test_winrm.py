#!/usr/bin/env python3
"""تست اتصال WinRM به کلاینت(ها) — پیش از راه‌اندازی کنسول اجرا کنید.

نمونه:
    python test_winrm.py -H pc01.smrw.local -u "SMRW\\svc-console" -p "Pass"
    python test_winrm.py -f hosts.txt -u "SMRW\\svc-console" -p "Pass"

اگر این اسکریپت OK بدهد، کنسول هم به همان کلاینت وصل می‌شود.
"""
import argparse
import base64
import sys

try:
    from winrm.protocol import Protocol
except ImportError:
    sys.exit("pywinrm نصب نیست:  pip install pywinrm requests-ntlm")

TEST_PS = r"""
[Console]::OutputEncoding=[System.Text.Encoding]::UTF8
[ordered]@{
  host   = $env:COMPUTERNAME
  user   = whoami
  time   = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
  winrm  = (Get-Service WinRM).Status
  psVer  = $PSVersionTable.PSVersion.ToString()
} | ConvertTo-Json
"""

HINTS = [
    ("timed out|timeout", "پاسخی نرسید: کلاینت خاموش است یا فایروال پورت 5985 مسدود است یا WinRM خاموش است."),
    ("refused|unreachable|10061", "پورت 5985 بسته است: قانون فایروال «WinRM-Console-In» را اعمال کنید."),
    ("401|unauthorized|access is denied", "احراز هویت رد شد: نام کاربری/رمز را چک کنید و اکانت را در Administrators محلی کلاینت قرار دهید."),
    ("resolve|getaddrinfo|no such host|name or service", "نام کلاینت resolve نشد: رکورد DNS یا FQDN را بررسی کنید."),
    ("ssl|certificate", "مشکل TLS: ابتدا با HTTP پورت 5985 تست کنید."),
]


def hint(err):
    low = (err or "").lower()
    for pat, msg in HINTS:
        import re
        if re.search(pat, low):
            return "💡 " + msg
    return "💡 خطای کامل بالا را بررسی کنید."


def test_host(host, user, password, timeout, scheme, port):
    endpoint = f"{scheme}://{host}:{port}/wsman"
    try:
        p = Protocol(endpoint, transport="ntlm", username=user, password=password,
                     read_timeout_sec=timeout + 10, operation_timeout_sec=timeout + 5,
                     server_cert_validation="ignore")
        b64 = base64.b64encode(TEST_PS.encode("utf-16-le")).decode("ascii")
        sid = p.open_shell()
        cid = p.run_command(sid, "powershell.exe",
                            ["-NoProfile", "-NonInteractive", "-EncodedCommand", b64])
        out, err, rc = p.get_command_output(sid, cid)
        p.close_shell(sid)
        text = out.decode("utf-8", "replace").strip()
        if rc == 0 and text:
            print(f"✅ {host}  →  OK")
            for line in text.splitlines():
                print("    " + line)
            return True
        print(f"❌ {host}  →  کد خروج {rc}: {err.decode('utf-8','replace')[:300]}")
        return False
    except Exception as e:
        err = f"{type(e).__name__}: {e}"
        print(f"❌ {host}  →  {err[:300]}\n   {hint(err)}")
        return False


def main():
    ap = argparse.ArgumentParser(description="تست WinRM")
    ap.add_argument("-H", "--hosts", help="کاما بین نام‌ها: pc01,pc02")
    ap.add_argument("-f", "--file", help="فایل متنی، هر خط یک نام کلاینت")
    ap.add_argument("-u", "--user", required=True, help="DOMAIN\\user")
    ap.add_argument("-p", "--password", required=True)
    ap.add_argument("-t", "--timeout", type=int, default=20)
    ap.add_argument("--scheme", default="http", choices=["http", "https"])
    ap.add_argument("--port", type=int, default=5985)
    args = ap.parse_args()

    hosts = []
    if args.hosts:
        hosts += [h.strip() for h in args.hosts.split(",") if h.strip()]
    if args.file:
        with open(args.file, "r", encoding="utf-8") as f:
            hosts += [line.strip() for line in f if line.strip() and not line.startswith("#")]
    if not hosts:
        ap.error("با -H یا -f حداقل یک کلاینت بدهید")

    ok = 0
    for h in hosts:
        ok += 1 if test_host(h, args.user, args.password, args.timeout, args.scheme, args.port) else 0
    print(f"\nنتیجه: {ok} از {len(hosts)} موفق")
    sys.exit(0 if ok == len(hosts) else 1)


if __name__ == "__main__":
    main()
