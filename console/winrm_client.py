"""اجرای PowerShell/CMD روی کلاینت‌ها از طریق WinRM.

معماری «بدون ایجنت»: روی کلاینت هیچ فایلی نصب نمی‌شود؛ فقط سرویس استاندارد
WinRM ویندوز (که توسط مایکروسافت امضا شده) استفاده می‌شود — به همین دلیل
آنتی‌ویروس (از جمله کاسپرسکی) چیزی برای شناسایی ندارد.
"""
import base64
import gzip
import json
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from winrm.protocol import Protocol
except ImportError:  # محیط توسعه بدون pywinrm
    Protocol = None

import config
from . import database as db
from .diagnostics import diagnose


# دستور سبک وضعیت‌سنجی: خروجی JSON با مشخصات پایه‌ی کلاینت
POLL_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$os=Get-CimInstance Win32_OperatingSystem
$cpu=(Get-CimInstance Win32_Processor | Measure-Object -Property LoadPercentage -Average).Average
$d=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
$avl=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { [pscustomobject]@{ N=$_.displayName; On=(($_.productState -band 0x1000) -ne 0) } })
$av=$null; $avOn=$false
$k=Get-Service | Where-Object { $_.Status -eq 'Running' -and ($_.Name -match '^(AVP|KAVFS)' -or ($_.DisplayName -match 'Kaspersky' -and $_.Name -notmatch '^klnagent')) } | Select-Object -First 1
if($k){ $av=$k.DisplayName; $avOn=$true }
else {
  $e=@($avl | Where-Object { $_.On -and $_.N -notmatch 'Defender' })[0]
  if(-not $e){ $e=@($avl | Where-Object { $_.On })[0] }
  if($e){ $av=$e.N; $avOn=$true }
  else {
    $kn=Get-Service | Where-Object { $_.DisplayName -match 'Kaspersky' } | Select-Object -First 1
    if($kn){ $av=$kn.DisplayName } elseif($avl.Count){ $av=$avl[0].N }
  }
}
if($av -and -not $avOn){ $av="$av (غیرفعال)" }
$boot=$os.LastBootUpTime
[pscustomobject]@{
  host=$env:COMPUTERNAME
  os=$os.Caption
  ver=$os.Version
  boot=if($boot){$boot.ToString('yyyy-MM-dd HH:mm:ss')}else{$null}
  cpu=$cpu
  ramT=[math]::Round($os.TotalVisibleMemorySize/1MB,2)
  ramF=[math]::Round($os.FreePhysicalMemory/1MB,2)
  diskC=[math]::Round($d.FreeSpace/1GB,1)
  diskT=[math]::Round($d.Size/1GB,1)
  av=$av
} | ConvertTo-Json -Compress
"""


def _protocol(host, timeout):
    if Protocol is None:
        raise RuntimeError("pywinrm نصب نیست — pip install pywinrm requests-ntlm")
    validation = ("ignore" if config.WINRM_SCHEME == "http"
                  else config.WINRM_CERT_VALIDATION)
    endpoint = f"{config.WINRM_SCHEME}://{host}:{config.WINRM_PORT}/wsman"
    return Protocol(
        endpoint,
        transport=config.WINRM_TRANSPORT,
        username=config.WINRM_USER,
        password=config.WINRM_PASSWORD,
        read_timeout_sec=timeout + 15,
        operation_timeout_sec=timeout + 5,
        server_cert_validation=validation,
    )


def _ps_b64(script):
    return base64.b64encode(script.encode("utf-16-le")).decode("ascii")


# سقف واقعی خط فرمان ویندوز/WinRM حدود 8191 کاراکتر است (نه 32767)؛ کمی حاشیه می‌گذاریم.
MAX_CMDLINE = 7800
_PS_PRE = "[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; "
_PS_BASE = ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]
# لودر ASCII: base64 → gzip → رشته → iex. (بدون % ^ & | < > " تا cmd.exe چیزی را تفسیر نکند)
_LOADER = ("$m=New-Object IO.MemoryStream(,[Convert]::FromBase64String('@@B64@@'));"
           "$g=New-Object IO.Compression.GZipStream($m,[IO.Compression.CompressionMode]::Decompress);"
           "$r=New-Object IO.StreamReader($g,[Text.Encoding]::UTF8);iex $r.ReadToEnd()")


def cmdline_len(exe, args):
    return len(exe) + sum(len(a) + 1 for a in args)


def build_ps_args(command):
    """آرگومان‌های powershell.exe برای اجرای command.

    کوتاه: -EncodedCommand (UTF-16+base64، ~2.7 برابر). بلند: همان متن gzip+base64 داخل -Command
    (فشرده‌سازی معمولاً ۳ تا ۵ برابر کوچک می‌کند). اگر باز هم جا نشد ValueError.
    """
    script = _PS_PRE + command
    args = _PS_BASE + ["-EncodedCommand", _ps_b64(script)]
    if cmdline_len("powershell.exe", args) <= MAX_CMDLINE:
        return args
    packed = base64.b64encode(gzip.compress(script.encode("utf-8"), 9)).decode("ascii")
    args = _PS_BASE + ["-Command", _LOADER.replace("@@B64@@", packed)]
    n = cmdline_len("powershell.exe", args)
    if n > MAX_CMDLINE:
        raise ValueError(f"اسکریپت حتی پس از فشرده‌سازی برای خط فرمان ویندوز بلند است ({n} > {MAX_CMDLINE})")
    return args


def cmd_args(command):
    return ["/c", "chcp 65001 >nul & " + command]


def command_fits(shell, command):
    """آیا این دستور روی خط فرمان WinRM جا می‌شود؟ (برای اعتبارسنجی قبل از ذخیره/اجرا)"""
    try:
        if shell == "powershell":
            build_ps_args(command)
        elif cmdline_len("cmd.exe", cmd_args(command)) > MAX_CMDLINE:
            return False
        return True
    except ValueError:
        return False


_CLIXML_MARK = "#< CLIXML"
_PS_TEXT_ESCAPES = (("_x000D_", "\r"), ("_x000A_", "\n"), ("_x0009_", "\t"))


def _clean_stderr(text):
    """stderr ویندوز اغلب به‌صورت CLIXML برمی‌گردد؛ رکوردهای progress (مثل
    «Preparing modules for first use») نویزند و فقط متن خطای واقعی باید بماند."""
    if _CLIXML_MARK not in text:
        return text
    body = text.split(_CLIXML_MARK, 1)[1]
    end = body.rfind("</Objs>")
    if end != -1:
        body = body[:end + 7]
    try:
        import xml.etree.ElementTree as ET
        root = ET.fromstring(body.strip())
    except Exception:
        return ""
    parts = []
    for el in root.iter():
        # المان‌ها namespaced هستند؛ فقط نام محلی مقایسه می‌شود
        if el.tag.rsplit("}", 1)[-1] == "S" and el.get("S") == "Error":
            t = el.text or ""
            for old, new in _PS_TEXT_ESCAPES:
                t = t.replace(old, new)
            parts.append(t.strip())
    return "\n".join(p for p in parts if p)


def run_command(host, shell, command, timeout=None, limit=None):
    """یک دستور را روی یک کلاینت اجرا می‌کند.

    خروجی: dict با کلیدهای ok / rc / output / error / diag
    diag یک JSON رشته‌ای از تشخیص فارسی خطا است (در صورت خطا).
    """
    timeout = timeout or config.WINRM_TIMEOUT
    limit = limit or config.OUTPUT_LIMIT
    result = {"ok": False, "rc": None, "output": "", "error": "", "diag": ""}
    try:
        if shell == "powershell":
            exe, args = "powershell.exe", build_ps_args(command)
        else:  # cmd
            exe, args = "cmd.exe", cmd_args(command)
            if cmdline_len(exe, args) > MAX_CMDLINE:
                raise ValueError(f"دستور CMD برای خط فرمان ویندوز بلند است (بیش از {MAX_CMDLINE} کاراکتر)")
    except ValueError as e:
        result["error"] = str(e)
        return result

    p = None
    shell_id = None
    try:
        p = _protocol(host, timeout)
        shell_id = p.open_shell()
        cmd_id = p.run_command(shell_id, exe, args)
        out, err, rc = p.get_command_output(shell_id, cmd_id)
        err_text = _clean_stderr(err.decode("utf-8", "replace"))
        result.update(
            ok=(rc == 0),
            rc=rc,
            output=out.decode("utf-8", "replace")[:limit],
            error=err_text[:limit],
        )
        if rc != 0 and not result["error"]:
            result["error"] = "کد خروج غیرصفر: " + str(rc)
    except Exception as e:  # timeout / auth / dns / ... همه طبقه‌بندی می‌شوند
        result["error"] = f"{type(e).__name__}: {e}"[:2000]
    finally:
        if p is not None and shell_id is not None:
            try:
                p.close_shell(shell_id)
            except Exception:
                pass

    d = diagnose(result["error"])
    if d:
        result["diag"] = json.dumps(d, ensure_ascii=False)
    return result


def run_on_many(hosts, shell, command, timeout=None, workers=None):
    """اجرای موازی یک دستور روی چند کلاینت — خروجی: dict hostname → result."""
    results = {}
    with ThreadPoolExecutor(max_workers=workers or config.EXEC_WORKERS) as pool:
        futures = {pool.submit(run_command, h, shell, command, timeout): h for h in hosts}
        for fut in as_completed(futures):
            host = futures[fut]
            try:
                results[host] = fut.result()
            except Exception as e:
                results[host] = {"ok": False, "rc": None, "output": "",
                                 "error": str(e), "diag": ""}
    return results


# ---------- وضعیت‌سنجی یک کلاینت و ذخیره در دیتابیس ----------
def _f(v):
    try:
        return round(float(v), 2)
    except (TypeError, ValueError):
        return None


def poll_one(host):
    """یک کلاینت را چک می‌کند و ردیف آن را به‌روزرسانی می‌کند (برای نخ پس‌زمینه)."""
    res = run_command(host, "powershell", POLL_PS, timeout=12)
    now = db.now()
    if res["ok"]:
        try:
            out = res["output"].strip()
            data = json.loads(out[out.find("{"):])
            db.thread_execute(
                """UPDATE clients SET status='online', last_error='', diag='',
                   os=?, os_ver=?, boot_time=?, cpu=?, ram_total=?, ram_free=?,
                   disk_c_free=?, disk_c_total=?, av_name=?, last_seen=?, updated_at=?
                   WHERE hostname=?""",
                (data.get("os") or "", data.get("ver") or "", data.get("boot") or "",
                 _f(data.get("cpu")), _f(data.get("ramT")), _f(data.get("ramF")),
                 _f(data.get("diskC")), _f(data.get("diskT")),
                 data.get("av") or "", now, now, host))
            return True
        except Exception as e:
            db.thread_execute(
                "UPDATE clients SET status='offline', last_error=?, diag=?, updated_at=? WHERE hostname=?",
                (f"خروجی نامعتبر از وضعیت‌سنجی: {e}", "", now, host))
            return False
    db.thread_execute(
        "UPDATE clients SET status='offline', last_error=?, diag=?, updated_at=? WHERE hostname=?",
        (res["error"][:2000], res["diag"], now, host))
    return False
