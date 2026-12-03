"""موجودی سخت‌افزار و نرم‌افزار با تاریخچه‌ی تغییرات و خروجی CSV.

جمع‌آوری: یک اسکریپت PowerShell فقط‌خواندنی روی کلاینت اجرا می‌شود و JSON برمی‌گرداند
(از مسیر مشترک executor؛ خودکار از طریق زمان‌بند یا دستی). سرور خروجی را با نسخه‌ی قبلی
مقایسه می‌کند: نرم‌افزار اضافه/حذف/به‌روز شد، قطعه‌ی سخت‌افزار عوض شد → ردیف در inv_changes.
اولین جمع‌آوری هر کلاینت «خط پایه» است و تغییر ثبت نمی‌کند.
"""
import csv
import io
import json

from . import database as db, scheduler

COLLECT_PS = r"""
$ErrorActionPreference='SilentlyContinue'; $ProgressPreference='SilentlyContinue'
$cs=Get-CimInstance Win32_ComputerSystem; $os=Get-CimInstance Win32_OperatingSystem; $bios=Get-CimInstance Win32_BIOS
$cpu=Get-CimInstance Win32_Processor | Select-Object -First 1
$bb=Get-CimInstance Win32_BaseBoard
$disks=@(Get-CimInstance Win32_DiskDrive | ForEach-Object { [pscustomobject]@{ model="$($_.Model)".Trim(); gb=[int][math]::Round($_.Size/1GB); serial="$($_.SerialNumber)".Trim(); iface="$($_.InterfaceType)" } })
$ram=@(Get-CimInstance Win32_PhysicalMemory | ForEach-Object { [pscustomobject]@{ slot="$($_.BankLabel)"; gb=[int]($_.Capacity/1GB); mhz=$_.Speed; mfr="$($_.Manufacturer)".Trim(); pn="$($_.PartNumber)".Trim() } })
$nics=@(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled=True' | ForEach-Object { [pscustomobject]@{ name="$($_.Description)"; mac="$($_.MACAddress)"; ip=(@($_.IPAddress) -join ', ') } })
$gpu=(@(Get-CimInstance Win32_VideoController | ForEach-Object { "$($_.Name)" }) -join '; ')
$hw=[pscustomobject]@{
  host=$env:COMPUTERNAME; manufacturer="$($cs.Manufacturer)".Trim(); model="$($cs.Model)".Trim(); serial="$($bios.SerialNumber)".Trim()
  bios="$($bios.SMBIOSBIOSVersion)"; board=("$($bb.Manufacturer) $($bb.Product)").Trim()
  cpu="$($cpu.Name)".Trim(); cores=$cpu.NumberOfCores; threads=$cpu.NumberOfLogicalProcessors
  ram_gb=[math]::Round($cs.TotalPhysicalMemory/1GB,1)
  os="$($os.Caption)"; os_ver="$($os.Version)"; os_build="$($os.BuildNumber)"
  os_install=$(if($os.InstallDate){$os.InstallDate.ToString('yyyy-MM-dd')}else{''})
  boot=$(if($os.LastBootUpTime){$os.LastBootUpTime.ToString('yyyy-MM-dd HH:mm')}else{''})
  user="$($cs.UserName)"; domain="$($cs.Domain)"; gpu=$gpu; disks=$disks; ram=$ram; nics=$nics
}
$paths='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$sw=@(Get-ItemProperty $paths | Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName } | ForEach-Object { [pscustomobject]@{ n="$($_.DisplayName)".Trim(); v="$($_.DisplayVersion)"; p="$($_.Publisher)"; d="$($_.InstallDate)" } })
[pscustomobject]@{ hw=$hw; sw=$sw } | ConvertTo-Json -Depth 5 -Compress
"""

# فیلدهایی که تغییرشان «تغییر سخت‌افزار/سیستم‌عامل» حساب می‌شود
HW_TRACKED = ("manufacturer", "model", "serial", "board", "cpu", "ram_gb", "gpu", "os", "os_ver", "os_build")


def _as_list(x):
    if x is None or x == "":
        return []
    return x if isinstance(x, list) else [x]


def parse_output(output):
    """JSON موجودی را از خروجی خام بیرون می‌کشد؛ در صورت خرابی ValueError."""
    s = (output or "").lstrip("\ufeff")
    i, j = s.find("{"), s.rfind("}")
    if i < 0 or j < i:
        raise ValueError("خروجی موجودی JSON نیست")
    data = json.loads(s[i:j + 1])
    if not isinstance(data, dict) or not isinstance(data.get("hw"), dict):
        raise ValueError("ساختار موجودی نامعتبر است")
    hw = data["hw"]
    for k in ("disks", "ram", "nics"):
        hw[k] = _as_list(hw.get(k))
    sw = {}
    for it in _as_list(data.get("sw")):
        if isinstance(it, dict) and str(it.get("n") or "").strip():
            sw[str(it["n"]).strip()] = (str(it.get("v") or ""), str(it.get("p") or ""), str(it.get("d") or ""))
    return hw, sw


def _disk_summary(hw):
    return "; ".join(f"{d.get('model', '')} {d.get('gb', '')}GB" for d in hw.get("disks", []))


def _ram_summary(hw):
    mods = hw.get("ram", [])
    return f"{hw.get('ram_gb', '')}GB" + (f" ({len(mods)} ماژول)" if mods else "")


def ingest(host, res):
    """هوک post: خروجی را ذخیره/مقایسه می‌کند و خروجی ذخیره‌شده در تاریخچه را به خلاصه بدل می‌کند."""
    if not res.get("ok"):
        return res
    try:
        hw, sw = parse_output(res["output"])
    except ValueError as e:
        return dict(res, ok=False, error=str(e))
    now = db.now()
    changes = store(host, hw, sw, now)
    return dict(res, output=f"موجودی ذخیره شد: {len(sw)} نرم‌افزار، {changes} تغییر نسبت به قبل")


def store(host, hw, sw, now):
    """ذخیره و diff؛ تعداد تغییرات ثبت‌شده را برمی‌گرداند."""
    n = 0
    old_rows = db.thread_query("SELECT data FROM inv_hw WHERE hostname=?", (host,))
    had_baseline = bool(old_rows)
    if had_baseline:
        try:
            old_hw = json.loads(old_rows[0]["data"])
        except ValueError:
            old_hw = {}
        for f in HW_TRACKED:
            a, b = str(old_hw.get(f, "")), str(hw.get(f, ""))
            if a != b:
                _change(host, now, "hw", "changed", f, a, b); n += 1
        for label, fn in (("disks", _disk_summary), ("ram", _ram_summary)):
            a, b = fn(old_hw), fn(hw)
            if a != b:
                _change(host, now, "hw", "changed", label, a, b); n += 1
    db.thread_execute("INSERT OR REPLACE INTO inv_hw(hostname,data,taken_at) VALUES(?,?,?)",
                      (host, json.dumps(hw, ensure_ascii=False), now))

    prev = {r["name"]: r for r in db.thread_query("SELECT * FROM inv_sw WHERE hostname=?", (host,))}
    for name, (ver, pub, dt) in sw.items():
        p = prev.get(name)
        if p is None:
            if had_baseline:
                _change(host, now, "sw", "added", name, "", ver); n += 1
            db.thread_execute(
                "INSERT INTO inv_sw(hostname,name,version,publisher,install_date,first_seen,last_seen) "
                "VALUES(?,?,?,?,?,?,?)", (host, name, ver, pub, dt, now, now))
        else:
            if p["version"] != ver:
                _change(host, now, "sw", "updated", name, p["version"], ver); n += 1
            db.thread_execute("UPDATE inv_sw SET version=?,publisher=?,install_date=?,last_seen=? "
                              "WHERE hostname=? AND name=?", (ver, pub, dt, now, host, name))
    for name, p in prev.items():
        if name not in sw:
            _change(host, now, "sw", "removed", name, p["version"], ""); n += 1
            db.thread_execute("DELETE FROM inv_sw WHERE hostname=? AND name=?", (host, name))
    return n


def _change(host, at, kind, change, item, old, new):
    db.thread_execute("INSERT INTO inv_changes(hostname,at,kind,change,item,old,new) VALUES(?,?,?,?,?,?,?)",
                      (host, at, kind, change, item, old, new))


# ---------- پرس‌وجوها ----------
def hw_rows():
    out = []
    for r in db.thread_query("SELECT h.hostname,h.data,h.taken_at FROM inv_hw h ORDER BY h.hostname"):
        try:
            hw = json.loads(r["data"])
        except ValueError:
            continue
        sw_n = db.thread_query("SELECT COUNT(*) AS n FROM inv_sw WHERE hostname=?", (r["hostname"],))[0]["n"]
        out.append(dict(hostname=r["hostname"], manufacturer=hw.get("manufacturer", ""), model=hw.get("model", ""),
                        serial=hw.get("serial", ""), cpu=hw.get("cpu", ""), ram_gb=hw.get("ram_gb", ""),
                        disks=_disk_summary(hw), gpu=hw.get("gpu", ""), os=hw.get("os", ""),
                        os_ver=hw.get("os_ver", ""), user=hw.get("user", ""), mac=", ".join(
                            n.get("mac", "") for n in hw.get("nics", [])),
                        ip=", ".join(n.get("ip", "") for n in hw.get("nics", [])),
                        sw_count=sw_n, taken_at=r["taken_at"]))
    return out


def host_detail(host):
    r = db.thread_query("SELECT data,taken_at FROM inv_hw WHERE hostname=?", (host,))
    if not r:
        return None
    sw = [dict(x) for x in db.thread_query(
        "SELECT name,version,publisher,install_date FROM inv_sw WHERE hostname=? ORDER BY name COLLATE NOCASE", (host,))]
    ch = [dict(x) for x in db.thread_query(
        "SELECT at,kind,change,item,old,new FROM inv_changes WHERE hostname=? ORDER BY id DESC LIMIT 200", (host,))]
    return dict(hw=json.loads(r[0]["data"]), taken_at=r[0]["taken_at"], sw=sw, changes=ch)


def sw_search(q="", limit=2000):
    like = f"%{q.strip()}%"
    rows = db.thread_query(
        "SELECT hostname,name,version,publisher,install_date,last_seen FROM inv_sw "
        "WHERE name LIKE ? OR publisher LIKE ? ORDER BY name COLLATE NOCASE, hostname LIMIT ?", (like, like, limit))
    return [dict(r) for r in rows]


def sw_summary(q="", limit=1000):
    like = f"%{q.strip()}%"
    rows = db.thread_query(
        "SELECT name,version,publisher,COUNT(*) AS hosts FROM inv_sw WHERE name LIKE ? OR publisher LIKE ? "
        "GROUP BY name,version ORDER BY hosts DESC, name COLLATE NOCASE LIMIT ?", (like, like, limit))
    return [dict(r) for r in rows]


def changes(host="", limit=500):
    if host:
        rows = db.thread_query("SELECT * FROM inv_changes WHERE hostname=? ORDER BY id DESC LIMIT ?", (host, limit))
    else:
        rows = db.thread_query("SELECT * FROM inv_changes ORDER BY id DESC LIMIT ?", (limit,))
    return [dict(r) for r in rows]


def never_collected():
    return [r["hostname"] for r in db.thread_query(
        "SELECT hostname FROM clients WHERE hostname NOT IN (SELECT hostname FROM inv_hw) ORDER BY hostname")]


# ---------- CSV (BOM برای نمایش درست فارسی در Excel) ----------
def to_csv(rows, columns):
    """columns: [(کلید, عنوان ستون)]"""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([t for _, t in columns])
    for r in rows:
        w.writerow([_csv_safe(r.get(k, "")) for k, _ in columns])
    return "\ufeff" + buf.getvalue()


def _csv_safe(v):
    """جلوگیری از CSV/Formula injection در Excel (مقداری که با = + - @ شروع شود)."""
    s = "" if v is None else str(v)
    return "'" + s if s[:1] in ("=", "+", "-", "@") else s


HW_COLUMNS = [("hostname", "کلاینت"), ("manufacturer", "سازنده"), ("model", "مدل"), ("serial", "سریال"),
              ("cpu", "پردازنده"), ("ram_gb", "RAM (GB)"), ("disks", "دیسک‌ها"), ("gpu", "گرافیک"),
              ("os", "سیستم‌عامل"), ("os_ver", "نسخه ویندوز"), ("user", "آخرین کاربر"), ("ip", "IP"),
              ("mac", "MAC"), ("sw_count", "تعداد نرم‌افزار"), ("taken_at", "زمان جمع‌آوری")]
SW_COLUMNS = [("hostname", "کلاینت"), ("name", "نرم‌افزار"), ("version", "نسخه"), ("publisher", "ناشر"),
              ("install_date", "تاریخ نصب"), ("last_seen", "آخرین مشاهده")]
CH_COLUMNS = [("at", "زمان"), ("hostname", "کلاینت"), ("kind", "نوع"), ("change", "تغییر"), ("item", "مورد"),
              ("old", "قبل"), ("new", "بعد")]
SWSUM_COLUMNS = [("name", "نرم‌افزار"), ("version", "نسخه"), ("publisher", "ناشر"), ("hosts", "تعداد کلاینت")]


def _build(ref, params):
    return dict(task_name="جمع‌آوری موجودی", shell="powershell", command=COLLECT_PS.strip(),
                timeout=180, post=ingest, limit=1_500_000)


scheduler.register("inventory", _build)
