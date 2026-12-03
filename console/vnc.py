"""UltraVNC: وضعیت سرور روی کلاینت (سرویس، نسخه، پورت واقعی) و ساخت فایل راه‌انداز Viewer.

نکته‌ی مهم: پورت UltraVNC همیشه 5900 نیست. اگر پورت 5900 در اختیار برنامه‌ی دیگری (مثلاً RealVNC) باشد،
UltraVNC خودش روی 5901 و ... می‌رود. پس پورت را از «پروسه‌ی شنودکننده» می‌خوانیم، نه حدس می‌زنیم.
"""
import json
import socket

import config
from . import remote, winrm_client

STATUS_PS = r"""
$ErrorActionPreference='SilentlyContinue'
$svc=@(Get-CimInstance Win32_Service | Where-Object { $_.PathName -match 'winvnc' } | ForEach-Object { [pscustomobject]@{ name="$($_.Name)"; state="$($_.State)"; start="$($_.StartMode)"; path="$($_.PathName)" } })
$exe=''
if($svc.Count){ $exe=($svc[0].path -replace '^"?([^"]*winvnc\.exe).*$','$1') }
if(-not $exe -or -not (Test-Path -LiteralPath $exe)){ $exe=''; foreach($c in 'C:\Program Files\uvnc\UltraVNC\winvnc.exe','C:\Program Files\uvnc bvba\UltraVNC\winvnc.exe','C:\Program Files (x86)\uvnc bvba\UltraVNC\winvnc.exe'){ if(Test-Path -LiteralPath $c){ $exe=$c; break } } }
$ver=''
if($exe){ $ver="$((Get-Item -LiteralPath $exe).VersionInfo.ProductVersion)" }
$ls=@(Get-NetTCPConnection -State Listen | Where-Object { $_.LocalPort -ge 5900 -and $_.LocalPort -le 5999 } | ForEach-Object { [pscustomobject]@{ port=[int]$_.LocalPort; pid=[int]$_.OwningProcess; proc="$((Get-Process -Id $_.OwningProcess).ProcessName)" } } | Group-Object port,proc | ForEach-Object { $_.Group[0] } | Sort-Object port)
[pscustomobject]@{ installed=[bool]$exe; exe=$exe; version=$ver; services=$svc; listeners=$ls; host=$env:COMPUTERNAME } | ConvertTo-Json -Compress -Depth 4
"""


def _list(x):
    if x is None or x == "":
        return []
    return x if isinstance(x, list) else [x]


def parse_status(output):
    """خروجی خام → dict تمیز: installed, version, service, ports (UltraVNC), others (برنامه‌های VNC دیگر), warnings."""
    s = (output or "").lstrip("\ufeff")
    i, j = s.find("{"), s.rfind("}")
    if i < 0 or j < i:
        raise ValueError("خروجی وضعیت VNC قابل‌فهم نیست")
    d = json.loads(s[i:j + 1])
    services = [x for x in _list(d.get("services")) if isinstance(x, dict)]
    listeners = [x for x in _list(d.get("listeners")) if isinstance(x, dict)]
    ports = sorted({int(x["port"]) for x in listeners if str(x.get("proc", "")).lower().startswith("winvnc")})
    others = [dict(port=int(x["port"]), proc=x.get("proc", "?")) for x in listeners
              if not str(x.get("proc", "")).lower().startswith("winvnc")]
    svc = services[0] if services else None
    warnings = []
    if not d.get("installed"):
        warnings.append("UltraVNC روی این کلاینت نصب نیست.")
    elif svc and svc.get("state") != "Running":
        warnings.append(f"سرویس {svc.get('name')} در حال اجرا نیست ({svc.get('state')}).")
    elif d.get("installed") and not ports:
        warnings.append("UltraVNC نصب است ولی روی هیچ پورت 5900–5999 شنود نمی‌کند (سرویس/برنامه بالا نیامده است).")
    if svc and svc.get("start") not in ("Auto", None):
        warnings.append(f"نوع راه‌اندازی سرویس «{svc.get('start')}» است؛ بعد از ری‌استارت خودکار بالا نمی‌آید (باید Auto باشد).")
    for o in others:
        if 5900 in [o["port"]] and ports and 5900 not in ports:
            warnings.append(f"پورت 5900 در اختیار «{o['proc']}» است؛ UltraVNC روی پورت {', '.join(map(str, ports))} شنود می‌کند.")
    return dict(installed=bool(d.get("installed")), version=d.get("version") or "", exe=d.get("exe") or "",
                service=svc, ports=ports, others=others, warnings=warnings, host=d.get("host") or "")


def _reachable(host, port, timeout=2.0):
    try:
        socket.create_connection((host, int(port)), timeout=timeout).close()
        return True
    except OSError:
        return False


def status(host):
    """وضعیت UltraVNC کلاینت + قابل‌دسترس‌بودن هر پورت از سرور کنسول. خطا: dict(ok=False,error=...)"""
    res = winrm_client.run_command(host, "powershell", STATUS_PS, timeout=25)
    if not res["ok"]:
        return dict(ok=False, error=res["error"] or "اتصال WinRM به کلاینت ممکن نشد")
    try:
        d = parse_status(res["output"])
    except (ValueError, KeyError, TypeError) as e:
        return dict(ok=False, error=str(e))
    d["ok"] = True
    d["reachable"] = {str(p): _reachable(host, p) for p in d["ports"]}
    return d


def check_port(port):
    p = int(port)
    if not 1 <= p <= 65535:
        raise ValueError("شماره‌ی پورت نامعتبر است")
    return p


def viewer_paths():
    custom = getattr(config, "VNC_VIEWER_PATH", None)
    if custom:
        return [custom] if isinstance(custom, str) else list(custom)
    return [r"%ProgramFiles%\uvnc\UltraVNC\vncviewer.exe", r"%ProgramFiles%\uvnc bvba\UltraVNC\vncviewer.exe",
            r"%ProgramFiles(x86)%\uvnc bvba\UltraVNC\vncviewer.exe", r"%ProgramFiles(x86)%\uvnc\UltraVNC\vncviewer.exe",
            r"%LOCALAPPDATA%\Programs\UltraVNC\vncviewer.exe", r"%ProgramFiles%\UltraVNC\vncviewer.exe"]


def launcher_cmd(host, port):
    """فایل batch که UltraVNC Viewer را (روی کامپیوتر ادمین) به host:port وصل می‌کند."""
    remote.check_host(host)
    port = check_port(port)
    args = getattr(config, "VNC_VIEWER_ARGS", "{host}::{port}").replace("{host}", host).replace("{port}", str(port))
    paths = " ".join(f'"{p}"' for p in viewer_paths())
    return ("@echo off\r\nrem UltraVNC viewer launcher - generated by management console\r\n"
            'set "V="\r\n'
            f'for %%P in ({paths}) do if not defined V if exist "%%~P" set "V=%%~P"\r\n'
            "if not defined V (\r\n"
            "  echo UltraVNC Viewer was not found on this computer.\r\n"
            "  echo Install the Viewer component of UltraVNC here, or set VNC_VIEWER_PATH in the console config.\r\n"
            "  pause\r\n  exit /b 1\r\n)\r\n"
            f'start "" "%V%" {args}\r\n')
