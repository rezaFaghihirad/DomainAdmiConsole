"""ترمینال تعاملی PowerShell روی کلاینت — بدون ایجنت و بدون وابستگی جدید.

ایده: هر دستور از همان مسیر WinRM قبلی اجرا می‌شود، اما «پوشه‌ی جاری» بین
دستورها حفظ می‌شود. سرور هیچ وضعیتی نگه نمی‌دارد (stateless)؛ مرورگر پوشه‌ی
جاری را با هر دستور می‌فرستد. برای هر دستور یک اسکریپت پوششی ساخته می‌شود که:
  1) اول به پوشه‌ی جاری می‌رود (Set-Location)
  2) دستور کاربر را اجرا و خروجی را مثل کنسول واقعی قالب‌بندی می‌کند (Out-String)
  3) در پایان، پوشه‌ی جدید و کد خروج را پشت یک مارکر یکتا چاپ می‌کند
سرور مارکر را از خروجی جدا و پوشه‌ی جدید را به مرورگر برمی‌گرداند. نتیجه:
`cd ..` واقعاً یک پوشه بالا می‌رود و prompt بعدی مسیر جدید را نشان می‌دهد؛ حتی
اگر سرور کنسول ری‌استارت شود، پوشه‌ی کاربر گم نمی‌شود.

محدودیت: متغیرها/تابع‌های تعریف‌شده بین دو دستور باقی نمی‌مانند (فقط پوشه‌ی جاری).
برای آن‌ها لازم است از PSRP (کتابخانه‌ی pypsrp) استفاده شود.
"""
import base64
import json
import secrets
import time

import config
from . import winrm_client
from .winrm_client import run_command

MAX_CWD_LEN = 500
PS_OUT_LIMIT = 200_000          # سقف کاراکتر خروجی که خود PowerShell می‌فرستد
RAW_LIMIT = 1_000_000           # سقف بایت خام WinRM (باید از PS_OUT_LIMIT بیشتر باشد)


def _b64(text):
    return base64.b64encode(text.encode("utf-8")).decode("ascii")


def _ps_prelude(cwd, mark):
    return (
        "$ProgressPreference='SilentlyContinue'\n"
        f"$__mark='{mark}'\n"
        f"$__cwd=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{_b64(cwd)}'))\n"
        "if($__cwd){ try{ Set-Location -LiteralPath $__cwd -ErrorAction Stop }"
        "catch{ Write-Output ('[!] مسیر قبلی در دسترس نیست: ' + $__cwd) } }\n"
    )


def _ps_trailer():
    # این بخش حتی اگر دستور کاربر خطا بدهد اجرا می‌شود (خارج از try)
    return (
        "$__rc=$LASTEXITCODE\n"
        "$__meta=[pscustomobject]@{"
        "cwd=(Get-Location).Path; rc=$__rc; "
        "host=$env:COMPUTERNAME; who=[Security.Principal.WindowsIdentity]::GetCurrent().Name; "
        "ps=$PSVersionTable.PSVersion.ToString()} | ConvertTo-Json -Compress\n"
        "Write-Output ($__mark + $__meta)\n"
    )


def build_exec_script(cwd, command, mark):
    """اسکریپت پوششی اجرای یک دستور در نشست."""
    body = (
        f"$__cmd=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{_b64(command)}'))\n"
        "$__out=''\n"
        "if($__cmd.Trim()){\n"
        "  try{ $__out=[string](Invoke-Expression $__cmd | Out-String -Width 200) }\n"
        "  catch{ $__out=[string]($_ | Out-String) }\n"
        f"  if($__out.Length -gt {PS_OUT_LIMIT}){{ "
        f"$__out=$__out.Substring(0,{PS_OUT_LIMIT})+\"`n[... خروجی بریده شد ...]\" }}\n"
        "  if($__out){ Write-Output $__out }\n"
        "}\n"
    )
    return _ps_prelude(cwd, mark) + body + _ps_trailer()


def build_complete_script(cwd, line, cursor, mark):
    """اسکریپت Tab-completion با موتور داخلی PowerShell."""
    return _ps_prelude(cwd, mark) + (
        f"$__line=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{_b64(line)}'))\n"
        f"$__r=[System.Management.Automation.CommandCompletion]::CompleteInput($__line,{int(cursor)},$null)\n"
        "$__res=[pscustomobject]@{"
        "start=$__r.ReplacementIndex; len=$__r.ReplacementLength; "
        "items=@($__r.CompletionMatches | Select-Object -First 60 -ExpandProperty CompletionText)"
        "} | ConvertTo-Json -Compress\n"
        "Write-Output ($__mark + $__res)\n"
    )


def _clean_cwd(cwd):
    cwd = str(cwd or "")
    if len(cwd) > MAX_CWD_LEN or "\x00" in cwd:
        return ""
    return cwd


def _split_marker(raw, mark):
    """خروجی خام را به (متن، متادیتا) تقسیم می‌کند؛ اگر مارکر نبود meta=None."""
    i = raw.rfind(mark)
    if i == -1:
        return raw, None
    text = raw[:i]
    tail = raw[i + len(mark):].strip().splitlines()
    try:
        return text, json.loads(tail[0]) if tail else None
    except ValueError:
        return text, None


def _too_big(script):
    """آیا اسکریپت (حتی پس از فشرده‌سازی خودکار) روی خط فرمان WinRM جا نمی‌شود؟"""
    return not winrm_client.command_fits("powershell", script)


def prompt_for(cwd):
    return f"PS {cwd}> " if cwd else "PS> "


def execute(host, command, cwd="", timeout=None):
    """یک دستور را روی کلاینت و در پوشه‌ی cwd اجرا می‌کند.

    خروجی: dict با output / error / diag / rc / cwd (پوشه‌ی جدید) / prompt / info
    """
    cwd = _clean_cwd(cwd)
    mark = "@@DCC-" + secrets.token_hex(8) + "@@"
    script = build_exec_script(cwd, command, mark)
    if _too_big(script):
        return {"ok": False, "output": "", "rc": None, "cwd": cwd, "prompt": prompt_for(cwd),
                "info": {}, "seconds": 0, "cut_short": False, "diag": "",
                "error": "دستور (با احتساب کاراکترهای غیرانگلیسی) برای ارسال از WinRM بیش از حد "
                         "طولانی است؛ آن را کوتاه‌تر کنید یا از «اجرای دستور چندخطی» استفاده کنید."}
    t0 = time.time()
    res = run_command(host, "powershell", script,
                      timeout=timeout or getattr(config, "TERM_TIMEOUT", 120),
                      limit=RAW_LIMIT)
    text, meta = _split_marker(res["output"].lstrip("\ufeff"), mark)
    new_cwd = (meta.get("cwd") if meta else None) or cwd
    return {
        "ok": res["ok"],
        "output": text.rstrip("\r\n"),
        "error": res["error"],
        "diag": res["diag"],
        "rc": meta.get("rc") if meta else res["rc"],
        "cwd": new_cwd,
        "prompt": prompt_for(new_cwd),
        "info": {k: meta.get(k) for k in ("host", "who", "ps")} if meta else {},
        "seconds": round(time.time() - t0, 1),
        # اجرا موفق بود ولی پایان اسکریپت (مارکر) نرسید؛ مثلاً کاربر exit زده است
        "cut_short": bool(res["ok"] and meta is None and command.strip()),
    }


def complete(host, line, cursor, cwd=""):
    """پیشنهادهای Tab-completion؛ خروجی: dict(start, len, items)"""
    mark = "@@DCC-" + secrets.token_hex(8) + "@@"
    script = build_complete_script(_clean_cwd(cwd), line, cursor, mark)
    if _too_big(script):
        return {"start": 0, "len": 0, "items": []}
    res = run_command(host, "powershell", script, timeout=20, limit=RAW_LIMIT)
    _, meta = _split_marker(res["output"].lstrip("\ufeff"), mark)
    if not meta:
        return {"start": 0, "len": 0, "items": []}
    items = meta.get("items") or []
    if isinstance(items, str):
        items = [items]
    return {"start": int(meta.get("start") or 0), "len": int(meta.get("len") or 0),
            "items": items}
