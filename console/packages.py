"""نصب نرم‌افزار (MSI/EXE بی‌صدا) با قانون تشخیص نصب‌بودن و گزارش نتیجه.

جریان: فایل بسته روی سرور کنسول (DATA_DIR/packages/<id>/) ذخیره می‌شود. هنگام اجرا:
  1. سرور یک لینک امضاشده‌ی کوتاه‌مدت می‌سازد (HMAC با SECRET_KEY؛ بدون نیاز به لاگین کلاینت)
  2. اسکریپت PowerShell از طریق WinRM روی کلاینت اجرا می‌شود و فایل را دانلود می‌کند
  3. SHA256 فایل با هشِ رسیده از کانال WinRM تطبیق داده می‌شود (حتی با گواهی خودامضا امن است)
  4. نصب بی‌صدا → بررسی کد خروج → اجرای دوباره‌ی «قانون تشخیص» → گزارش JSON
نیاز: کلاینت‌ها باید به PUBLIC_URL سرور کنسول دسترسی شبکه داشته باشند.
"""
import hashlib
import hmac
import json
import os
import re
import shutil
import socket
import time
from urllib.parse import quote

import config
from . import database as db, scheduler

URL_TTL_SEC = 90 * 60
_secret = None


def set_secret(key):
    """کلید نهایی برنامه (ممکن است از فایل data/secret_key بیاید، نه config) برای امضای لینک‌ها."""
    global _secret
    _secret = key


def _key():
    k = _secret or getattr(config, "SECRET_KEY", "")
    if not k:
        raise RuntimeError("SECRET_KEY تنظیم نشده است")
    return k.encode()
DETECT_TYPES = ("none", "registry", "file", "msi_code")
ACTIONS = ("install", "uninstall", "detect")
GUID_RE = re.compile(r"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}")


def max_upload_bytes():
    return int(getattr(config, "MAX_UPLOAD_MB", 1024)) * 1024 * 1024


def pkg_dir(pid):
    return os.path.join(config.DATA_DIR, "packages", str(int(pid)))


def safe_filename(name):
    name = os.path.basename(str(name or "").replace("\\", "/"))
    name = re.sub(r"[^\w.\-() ]", "_", name, flags=re.UNICODE).strip(" .")
    return name[:120]


# ---------- لینک امضاشده ----------
def _sig(pid, exp, sha):
    return hmac.new(_key(), f"{int(pid)}:{int(exp)}:{sha}".encode(), hashlib.sha256).hexdigest()[:40]


def make_url(pkg, now=None):
    exp = int((now or time.time()) + URL_TTL_SEC)
    return (f"{config.PUBLIC_URL.rstrip('/')}/dl/{pkg['id']}/{exp}/{_sig(pkg['id'], exp, pkg['sha256'])}/"
            f"{quote(pkg['filename'])}")


def verify(pid, exp, sig, now=None):
    """بسته را برمی‌گرداند اگر امضا درست و منقضی‌نشده باشد."""
    try:
        exp = int(exp)
    except (TypeError, ValueError):
        return None
    if exp < (now or time.time()):
        return None
    p = get(pid)
    if not p or not hmac.compare_digest(sig, _sig(pid, exp, p["sha256"])):
        return None
    return p


# ---------- مدل ----------
def get(pid):
    r = db.thread_query("SELECT * FROM packages WHERE id=?", (pid,))
    return dict(r[0]) if r else None


def validate_meta(data, kind=None):
    name = str(data.get("name") or "").strip()
    if not name or len(name) > 100:
        raise ValueError("نام نرم‌افزار الزامی است")
    version = str(data.get("version") or "").strip()[:40]
    args = str(data.get("silent_args") or "").strip()
    uninst = str(data.get("uninstall_cmd") or "").strip()
    if "\n" in args or "\r" in args or len(args) > 300:
        raise ValueError("آرگومان‌های نصب بی‌صدا نامعتبر است (تک‌خطی، حداکثر ۳۰۰ کاراکتر)")
    if "\n" in uninst or "\r" in uninst or len(uninst) > 400:
        raise ValueError("دستور حذف نامعتبر است (تک‌خطی، حداکثر ۴۰۰ کاراکتر)")
    dt = data.get("detect_type") or "none"
    dv = str(data.get("detect_value") or "").strip()
    dver = str(data.get("detect_version") or "").strip()
    if dt not in DETECT_TYPES:
        raise ValueError("نوع قانون تشخیص نامعتبر است")
    if dt != "none" and not dv:
        raise ValueError("مقدار قانون تشخیص را وارد کنید")
    if dt == "msi_code" and not GUID_RE.fullmatch(dv):
        raise ValueError("ProductCode باید به شکل {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX} باشد")
    if dt == "file" and not re.match(r"[A-Za-z]:\\", dv):
        raise ValueError("مسیر فایل باید کامل باشد (مثال: C:\\Program Files\\App\\app.exe)")
    if dver and not re.fullmatch(r"\d+(\.\d+){0,3}", dver):
        raise ValueError("حداقل نسخه باید مثل 1.2.3 باشد")
    try:
        timeout = max(60, min(3600, int(data.get("timeout") or 900)))
    except (TypeError, ValueError):
        raise ValueError("timeout نامعتبر است")
    return dict(name=name, version=version, silent_args=args, detect_type=dt, detect_value=dv,
                detect_version=dver, uninstall_cmd=uninst, timeout=timeout,
                notes=str(data.get("notes") or "").strip()[:500])


def create(meta, stream, filename, user):
    """بسته‌ی جدید: فایل را استریم و هش می‌کند. ValueError در ورودی نامعتبر."""
    filename = safe_filename(filename)
    ext = os.path.splitext(filename)[1].lower()
    if ext not in (".msi", ".exe"):
        raise ValueError("فقط فایل .msi یا .exe پذیرفته می‌شود")
    m = validate_meta(meta)
    pid = db.thread_execute(
        "INSERT INTO packages(name,version,kind,filename,sha256,size,silent_args,detect_type,detect_value,"
        "detect_version,uninstall_cmd,timeout,notes,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        (m["name"], m["version"], ext[1:], filename, "", 0, m["silent_args"], m["detect_type"], m["detect_value"],
         m["detect_version"], m["uninstall_cmd"], m["timeout"], m["notes"], user, db.now()))
    d = pkg_dir(pid)
    os.makedirs(d, exist_ok=True)
    h, size, limit = hashlib.sha256(), 0, max_upload_bytes()
    try:
        with open(os.path.join(d, filename), "wb") as out:
            while True:
                chunk = stream.read(1024 * 1024)
                if not chunk:
                    break
                size += len(chunk)
                if size > limit:
                    raise ValueError(f"حجم فایل بیش از سقف مجاز ({limit // 1048576} مگابایت) است")
                h.update(chunk)
                out.write(chunk)
        if size == 0:
            raise ValueError("فایل خالی است")
    except Exception:
        shutil.rmtree(d, ignore_errors=True)
        db.thread_execute("DELETE FROM packages WHERE id=?", (pid,))
        raise
    db.thread_execute("UPDATE packages SET sha256=?, size=? WHERE id=?", (h.hexdigest().upper(), size, pid))
    return pid


def update_meta(pid, data):
    if not get(pid):
        raise ValueError("بسته پیدا نشد")
    m = validate_meta(data)
    db.thread_execute(
        "UPDATE packages SET name=?,version=?,silent_args=?,detect_type=?,detect_value=?,detect_version=?,"
        "uninstall_cmd=?,timeout=?,notes=? WHERE id=?",
        (m["name"], m["version"], m["silent_args"], m["detect_type"], m["detect_value"], m["detect_version"],
         m["uninstall_cmd"], m["timeout"], m["notes"], pid))


def delete(pid):
    shutil.rmtree(pkg_dir(pid), ignore_errors=True)
    db.thread_execute("DELETE FROM packages WHERE id=?", (pid,))
    db.thread_execute("DELETE FROM pkg_state WHERE package_id=?", (pid,))


def file_path(p):
    return os.path.join(pkg_dir(p["id"]), p["filename"])


def list_packages():
    out = []
    for r in db.thread_query("SELECT * FROM packages ORDER BY id DESC"):
        d = dict(r)
        counts = {x["state"]: x["n"] for x in db.thread_query(
            "SELECT state, COUNT(*) AS n FROM pkg_state WHERE package_id=? GROUP BY state", (d["id"],))}
        d.update(installed=counts.get("installed", 0), missing=counts.get("missing", 0),
                 failed=counts.get("failed", 0), unknown=counts.get("unknown", 0))
        out.append(d)
    return out


def states(pid):
    st = {r["hostname"]: dict(r) for r in db.thread_query("SELECT * FROM pkg_state WHERE package_id=?", (pid,))}
    rows = []
    for c in db.thread_query("SELECT hostname,status FROM clients ORDER BY hostname"):
        s = st.get(c["hostname"])
        rows.append(dict(hostname=c["hostname"], online=c["status"] == "online",
                         state=s["state"] if s else "unknown", version=s["version"] if s else "",
                         detail=s["detail"] if s else "هنوز بررسی نشده", checked_at=s["checked_at"] if s else ""))
    return rows


STATE_COLUMNS = [("hostname", "کلاینت"), ("state", "وضعیت"), ("version", "نسخه"), ("detail", "جزئیات"),
                 ("checked_at", "آخرین بررسی")]


# ---------- اسکریپت کلاینت ----------
def q(s):
    """رشته‌ی امن برای PowerShell: داخل '...' با دوبل‌کردن '."""
    return "'" + str(s).replace("'", "''") + "'"


SCRIPT = r"""
$ErrorActionPreference='Stop'; $ProgressPreference='SilentlyContinue'
$action=__ACTION__; $kind=__KIND__; $mode=__MODE__; $url=__URL__; $sha=__SHA__; $fname=__FNAME__; $pargs=__ARGS__
$dtype=__DTYPE__; $dval=__DVAL__; $dver=__DVER__; $uninst=__UNINST__; $note=__NOTE__
$res=[ordered]@{ ok=$false; state='unknown'; version=''; detail=''; exit=$null; reboot=$false; steps=@() }
function Step($t){ $res.steps += "$t" }
if($note){ Step $note }
function ConvV($s){ try{ [version]((("$s") -replace '[^\d\.].*$','').Trim('.')) }catch{ $null } }
function Get-Info {
  $o=[pscustomobject]@{ found=$false; version=''; uninstall='' }
  if($dtype -eq 'registry'){
    $m=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like $dval } | Select-Object -First 1
    if($m){ $o.found=$true; $o.version="$($m.DisplayVersion)"; $o.uninstall=$(if($m.QuietUninstallString){"$($m.QuietUninstallString)"}else{"$($m.UninstallString)"}) }
  } elseif($dtype -eq 'msi_code'){
    foreach($b in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall'){
      $k=Join-Path $b $dval
      if(Test-Path -LiteralPath $k){ $o.found=$true; $o.version="$((Get-ItemProperty -LiteralPath $k).DisplayVersion)"; break }
    }
  } elseif($dtype -eq 'file'){
    if(Test-Path -LiteralPath $dval){ $o.found=$true; $o.version="$((Get-Item -LiteralPath $dval).VersionInfo.ProductVersion)" }
  }
  if($o.found -and $dver){ $iv=ConvV $o.version; $mv=ConvV $dver; if($iv -and $mv -and $iv -lt $mv){ $o.found=$false } }
  $o
}
function Run-Cmd($cmdline){
  $p=Start-Process -FilePath 'cmd.exe' -ArgumentList ('/c ' + $cmdline) -Wait -PassThru
  $p.ExitCode
}
function Similar-Names {
  $w=(("$dval") -replace '[\*\?\[\]]',' ').Trim().Split(' ')[0]
  if(-not $w){ return '' }
  $n=@(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -like "*$w*" } | ForEach-Object { "$($_.DisplayName)" } | Select-Object -First 4)
  if($n.Count){ return ' | نام‌های مشابه در سیستم: ' + ($n -join '؛ ') } else { return " | هیچ نرم‌افزاری شبیه «$w» در لیست نصب‌شده‌ها نیست" }
}
$dir='C:\Windows\Temp\dcc-pkg'; $log=Join-Path $dir 'install.log'; $dst=Join-Path $dir $fname
try {
  Step ('سیستم: ' + $env:COMPUTERNAME + ' / ' + $env:PROCESSOR_ARCHITECTURE + ' / PowerShell ' + $PSVersionTable.PSVersion)
  $info=Get-Info
  if($action -eq 'detect'){
    $res.ok=$true; $res.state=$(if($info.found){'installed'}else{'missing'}); $res.version=$info.version
    $res.detail=$(if($dtype -eq 'none'){'قانون تشخیص تعریف نشده است'}elseif($info.found){'نصب است'}else{'نصب نیست' + (Similar-Names)})
  }
  elseif($action -eq 'install'){
    if($info.found){ $res.ok=$true; $res.state='installed'; $res.version=$info.version; $res.detail='از قبل نصب بود؛ دوباره نصب نشد' }
    else {
      New-Item -ItemType Directory -Force -Path $dir | Out-Null
      if($mode -eq 'http'){
        Step ('دانلود از کنسول (' + ([uri]$url).Authority + ')')
        [Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
        if($url -like 'https*'){ Add-Type -TypeDefinition 'using System.Net; public class DccTrust { public static void On(){ ServicePointManager.ServerCertificateValidationCallback = delegate { return true; }; } }'; [DccTrust]::On() }
        $sw=[Diagnostics.Stopwatch]::StartNew()
        (New-Object System.Net.WebClient).DownloadFile($url,$dst)
        Step ('دانلود شد: {0:N1} MB در {1:N1} ثانیه' -f ((Get-Item -LiteralPath $dst).Length/1MB),$sw.Elapsed.TotalSeconds)
      } else {
        if(-not (Test-Path -LiteralPath $dst)){ throw "فایل ارسال‌شده توسط کنسول روی کلاینت پیدا نشد: $dst" }
        Step ('فایل از طریق SMB روی کلاینت است ({0:N1} MB)' -f ((Get-Item -LiteralPath $dst).Length/1MB))
      }
      $h=(Get-FileHash -Algorithm SHA256 -LiteralPath $dst).Hash
      if($h -ne $sha){ Remove-Item -LiteralPath $dst -Force; throw "SHA256 فایل با مقدار انتظار نمی‌خواند؛ نصب انجام نشد (دریافتی: $h)" }
      Step 'SHA256 تأیید شد'
      $ia=$pargs
      if($kind -eq 'exe' -and $pargs -match '(?i)/(very)?silent' -and $pargs -notmatch '(?i)/LOG'){ $ia=($pargs + ' /LOG="' + $log + '"').Trim() }
      Step 'اجرای نصب‌کننده…'
      if($kind -eq 'msi'){ $a='/i "' + $dst + '" /qn /norestart /l*v "' + $log + '" ' + $pargs; $p=Start-Process -FilePath 'msiexec.exe' -ArgumentList $a -Wait -PassThru }
      elseif($ia){ $p=Start-Process -FilePath $dst -ArgumentList $ia -Wait -PassThru }
      else { $p=Start-Process -FilePath $dst -Wait -PassThru }
      $res.exit=$p.ExitCode
      Step ('کد خروج نصب‌کننده: ' + $p.ExitCode)
      $okcode=($p.ExitCode -eq 0 -or $p.ExitCode -eq 3010 -or $p.ExitCode -eq 1641)
      $res.reboot=($p.ExitCode -eq 3010 -or $p.ExitCode -eq 1641)
      $after=Get-Info
      $tail=''
      if(Test-Path -LiteralPath $log){ $tail=((Get-Content -LiteralPath $log -Tail 12 -ErrorAction SilentlyContinue) -join ' | ') }
      if($dtype -eq 'none'){ $res.ok=$okcode; $res.state=$(if($okcode){'installed'}else{'failed'}); $res.detail="کد خروج نصب: $($p.ExitCode) (قانون تشخیص تعریف نشده)" }
      elseif($after.found){ $res.ok=$true; $res.state='installed'; $res.version=$after.version; $res.detail="نصب شد (کد خروج $($p.ExitCode))" + $(if($res.reboot){' — نیاز به ری‌استارت'}else{''}) }
      else { $res.state='failed'; $res.detail="بعد از نصب، قانون تشخیص برقرار نشد (کد خروج $($p.ExitCode))" + (Similar-Names) + $(if(-not $okcode -and $tail){' | لاگ نصب‌کننده: ' + $tail}else{''}) }
    }
  }
  elseif($action -eq 'uninstall'){
    if($dtype -ne 'none' -and -not $info.found){ $res.ok=$true; $res.state='missing'; $res.detail='از قبل نصب نبود' }
    else {
      $cmd=$uninst
      if(-not $cmd -and $dtype -eq 'msi_code'){ $cmd='msiexec.exe /x ' + $dval + ' /qn /norestart' }
      if(-not $cmd -and $info.uninstall){
        $cmd=$info.uninstall
        if($cmd -match '(?i)msiexec' -and $cmd -notmatch '/q'){ $cmd=($cmd -replace '(?i)/I\s*\{','/X {') + ' /qn /norestart' }
      }
      if(-not $cmd){ throw 'دستور حذف مشخص نیست؛ در تعریف بسته «دستور حذف» را وارد کنید' }
      Step ('اجرای حذف: ' + $cmd)
      $res.exit=Run-Cmd $cmd
      $res.reboot=($res.exit -eq 3010 -or $res.exit -eq 1641)
      $after=Get-Info
      if($dtype -eq 'none'){ $okc=($res.exit -eq 0 -or $res.reboot); $res.ok=$okc; $res.state=$(if($okc){'missing'}else{'failed'}); $res.detail="کد خروج حذف: $($res.exit)" }
      elseif(-not $after.found){ $res.ok=$true; $res.state='missing'; $res.detail="حذف شد (کد خروج $($res.exit))" }
      else { $res.state='failed'; $res.version=$after.version; $res.detail="بعد از حذف هنوز نصب است (کد خروج $($res.exit))" }
    }
  }
} catch { $res.ok=$false; $res.state='failed'; $res.detail="$($_.Exception.Message)" }
if($action -eq 'install'){ Remove-Item -LiteralPath $dst,$log -Force -ErrorAction SilentlyContinue }
$res | ConvertTo-Json -Compress -Depth 4
"""


# ---------- روش‌های ارسال فایل به کلاینت ----------
DELIVERY = ("auto", "smb", "http")
CLIENT_DIR = r"C:\Windows\Temp\dcc-pkg"


def default_delivery():
    d = getattr(config, "PKG_DELIVERY", "auto")
    return d if d in DELIVERY else "auto"


def smb_root(host):
    """مسیر پوشه‌ی موقت روی C$ کلاینت (قابل تغییر با config.PKG_SMB_PATH؛ مثلاً برای تست)."""
    return getattr(config, "PKG_SMB_PATH", r"\\{host}\C$\Windows\Temp\dcc-pkg").format(host=host)


def push_smb(pkg, host):
    """فایل بسته را از سرور کنسول روی C$ کلاینت می‌گذارد (با هویت ویندوزی پروسه‌ی کنسول).

    خروجی: (True, توضیح) یا (False, علت). نیازی به اتصال کلاینت به سرور کنسول نیست.
    """
    root = smb_root(host)
    try:
        if root.startswith("\\\\"):                  # پیش‌بررسی سریع پورت 445 تا کلاینت خاموش/بسته، دقیقه‌ها معطل نکند
            try:
                socket.create_connection((host, 445), timeout=4).close()
            except OSError as e:
                return False, f"پورت SMB (445) کلاینت در دسترس نیست: {e}"
        os.makedirs(root, exist_ok=True)
        dst = os.path.join(root, pkg["filename"])
        src = file_path(pkg)
        if os.path.isfile(dst) and os.path.getsize(dst) == os.path.getsize(src) and _sha256(dst) == pkg["sha256"].upper():
            return True, "فایل از قبل روی کلاینت بود"
        shutil.copyfile(src, dst)
        return True, "فایل با SMB روی کلاینت کپی شد"
    except PermissionError:
        return False, "دسترسی به C$ کلاینت رد شد (پروسه‌ی کنسول با حساب ادمین دامین اجرا نمی‌شود)"
    except OSError as e:
        return False, str(e)[:200]


def _sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest().upper()


def build_script(pkg, action, url=None, mode="http", note=""):
    if action not in ACTIONS:
        raise ValueError("عملیات نامعتبر است")
    use_url = (url or (make_url(pkg) if (mode == "http" and action == "install") else ""))
    m = {"__ACTION__": action, "__KIND__": pkg["kind"], "__MODE__": mode, "__URL__": use_url,
         "__SHA__": pkg["sha256"].upper(), "__FNAME__": pkg["filename"], "__ARGS__": pkg["silent_args"],
         "__DTYPE__": pkg["detect_type"], "__DVAL__": pkg["detect_value"], "__DVER__": pkg["detect_version"],
         "__UNINST__": pkg["uninstall_cmd"], "__NOTE__": note}
    # جایگذاری یک‌مرحله‌ای: مقدار یک فیلد هرگز دوباره پردازش نمی‌شود
    s = re.sub(r"__[A-Z]+__", lambda x: q(m[x.group(0)]) if x.group(0) in m else x.group(0), SCRIPT)
    return s.strip()


def parse_result(output):
    for line in reversed((output or "").lstrip("\ufeff").strip().splitlines()):
        line = line.strip()
        if line.startswith("{") and '"state"' in line:
            return json.loads(line)
    raise ValueError("خروجی نصب قابل‌فهم نیست")


def ingest(pid, host, res):
    now = db.now()
    try:
        if not res.get("ok"):
            raise ValueError("اجرا ناموفق: " + (res.get("error") or res.get("diag") or "")[:300])
        d = parse_result(res["output"])
    except ValueError as e:
        old = db.thread_query("SELECT state,version FROM pkg_state WHERE package_id=? AND hostname=?", (pid, host))
        db.thread_execute("INSERT OR REPLACE INTO pkg_state(package_id,hostname,state,version,detail,checked_at) "
                          "VALUES(?,?,?,?,?,?)", (pid, host, old[0]["state"] if old else "unknown",
                                                  old[0]["version"] if old else "", str(e)[:500], now))
        return dict(res, ok=False, error=str(e))
    state = d.get("state") if d.get("state") in ("installed", "missing", "failed") else "unknown"
    steps = d.get("steps") or []
    if isinstance(steps, str):
        steps = [steps]
    db.thread_execute("INSERT OR REPLACE INTO pkg_state(package_id,hostname,state,version,detail,checked_at) "
                      "VALUES(?,?,?,?,?,?)", (pid, host, state, str(d.get("version") or ""),
                                              str(d.get("detail") or "")[:500], now))
    mark = {"installed": "✅", "missing": "➖", "failed": "❌"}.get(state, "❔")
    text = f"{mark} {state}: {d.get('detail', '')}" + ("\n— مراحل —\n" + "\n".join(f"{i + 1}. {x}" for i, x in enumerate(steps)) if steps else "")
    return dict(res, ok=bool(d.get("ok")), output=text, error="" if d.get("ok") else str(d.get("detail") or ""))


def _build(ref, params):
    pkg = get(int(ref)) if str(ref).isdigit() else None
    if not pkg:
        raise ValueError("بسته پیدا نشد")
    if not os.path.isfile(file_path(pkg)):
        raise ValueError("فایل بسته روی سرور موجود نیست")
    params = params or {}
    action = params.get("action", "install")
    delivery = params.get("delivery") if params.get("delivery") in DELIVERY else default_delivery()
    pid = pkg["id"]
    names = dict(install="نصب", uninstall="حذف", detect="تشخیص")

    def command_for(host):
        mode, note = "http", ""
        if action == "install" and delivery in ("auto", "smb"):
            ok, msg = push_smb(pkg, host)
            if ok:
                mode, note = "local", msg
            elif delivery == "smb":
                raise RuntimeError("ارسال SMB ناموفق: " + msg)
            else:
                note = f"ارسال SMB ناموفق ({msg}) ← دانلود HTTP از کنسول"
        return build_script(pkg, action, mode=mode, note=note)

    build_script(pkg, action, mode="http")          # اعتبارسنجی زودهنگام (ValueError/طول) — فقط برای کنترل
    # متن ذخیره‌شده در «تاریخچه» نمونه‌ای بدون لینک دانلود است (لینک امضاشده نباید در تاریخچه بماند)
    return dict(task_name=f"{names[action]} نرم‌افزار: {pkg['name']}", shell="powershell",
                command=build_script(pkg, action, mode="local", note="(نمونه؛ روش ارسال برای هر کلاینت جداگانه تعیین می‌شود)"),
                command_for=command_for, timeout=int(pkg["timeout"]),
                post=lambda host, res: ingest(pid, host, res))


scheduler.register("deploy", _build)
