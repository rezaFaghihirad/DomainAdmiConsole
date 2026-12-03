"""تسک‌های آماده‌ی داخلی (بخش ۱: اطلاعات، سخت‌افزار و سلامت، امنیت).

قواعد نوشتن تسک (برای ویرایش/افزودن):
  • جایگاه پارامتر: %%KEY%%  (نه str.format، چون PowerShell از {} استفاده می‌کند)
  • پارامتر را داخل '...' بگذارید، یا برای آن pattern (regex کامل) تعریف کنید.
  • هر Format-Table / Format-List را با | Out-String -Width 220 تمام کنید؛ وگرنه
    در خروجی غیرتعاملی ترتیب خطوط به‌هم می‌ریزد و ستون‌ها بریده می‌شوند.
  • بعد از متغیر در رشته‌ی "..." مستقیم «:» نگذارید ("$x: " خطاست؛ از "${x}: " یا "$($x): " استفاده کنید).
  • طول اسکریپت: کمتر از ~۹۰۰۰ کاراکتر (محدودیت طول command-line ویندوز).
"""

C_INFO = "اطلاعات و بررسی"
C_HW = "سخت‌افزار و سلامت"
C_SEC = "امنیت"
C_LOG = "تحلیل لاگ و رخدادها"
C_NET = "شبکه و دامین"
C_MAINT = "نگهداری و رفع مشکل"
C_DANGER = "عملیات حساس"

CATEGORIES = [C_INFO, C_HW, C_SEC, C_LOG, C_NET, C_MAINT, C_DANGER]


def P(key, label, default="", pattern=None, required=False):
    """تعریف یک پارامتر. pattern = regex کامل (fullmatch) روی مقدار."""
    d = dict(key=key, label=label, default=default)
    if pattern:
        d["pattern"] = pattern
    if required:
        d["required"] = True
    return d


def T(id, name, cat, desc, cmd, shell="powershell", danger=False, params=None, timeout=0):
    return dict(id=id, name=name, cat=cat, shell=shell, danger=danger, desc=desc,
                cmd=cmd.strip(), params=params or [], timeout=timeout)


TASKS = [
    # ================= اطلاعات و بررسی =================
    T("sys_info", "مشخصات کامل سیستم", C_INFO,
      "نام سیستم، دامین، کاربر لاگین‌شده، سیستم‌عامل، زمان بوت/آپ‌تایم، بار CPU، RAM و دیسک‌ها",
      r"""
$cs=Get-CimInstance Win32_ComputerSystem; $os=Get-CimInstance Win32_OperatingSystem
"Host       : $env:COMPUTERNAME"
"Domain     : $($cs.Domain)"
"LoggedUser : $($cs.UserName)"
"OS         : $($os.Caption)  $($os.Version)"
"Boot       : $($os.LastBootUpTime)   Uptime: $((Get-Date)-$os.LastBootUpTime)"
"CPU Load   : $((Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average)%"
"RAM(GB)    : free $([math]::Round($os.FreePhysicalMemory/1MB,1)) / total $([math]::Round($os.TotalVisibleMemorySize/1MB,1))"
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | ForEach-Object {
  "Disk $($_.DeviceID)  free $([math]::Round($_.FreeSpace/1GB,1)) / $([math]::Round($_.Size/1GB,1)) GB"
}
"""),
    T("current_time", "نام سیستم و ساعت", C_INFO,
      "نام کلاینت، تاریخ/ساعت فعلی، منطقه زمانی و وضعیت همگام‌سازی زمان",
      r"""
"Host : $env:COMPUTERNAME"
"Time : $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
"TZ   : $((Get-TimeZone).Id)"
w32tm /query /status
"""),
    T("running_processes", "پروسس‌های در حال اجرا (بر اساس حافظه)", C_INFO,
      "۲۵ پروسه‌ی پرمصرف بر اساس حافظه + مسیر فایل اجرایی",
      r"""
Get-Process | Sort-Object WS -Descending | Select-Object -First 25 @{n='Mem(MB)';e={[int]($_.WS/1MB)}},@{n='CPU(s)';e={[int]$_.CPU}},Id,ProcessName,Path | Format-Table -AutoSize | Out-String -Width 220
"""),
    T("top_cpu", "پرمصرف‌ترین پروسه‌ها از نظر CPU (لحظه‌ای)", C_INFO,
      "۱۰ پروسه‌ی پرمصرف CPU در همین لحظه — برای پیدا کردن دلیل «سیستم کند است»",
      r"""
$p=Get-CimInstance Win32_PerfFormattedData_PerfProc_Process | Where-Object { $_.Name -ne '_Total' -and $_.Name -ne 'Idle' } | Sort-Object PercentProcessorTime -Descending | Select-Object -First 10 @{n='Process';e={$_.Name}},@{n='PID';e={$_.IDProcess}},@{n='CPU%';e={$_.PercentProcessorTime}},@{n='Mem(MB)';e={[int]($_.WorkingSet/1MB)}}
$p | Format-Table -AutoSize | Out-String -Width 220
"CPU total load: $((Get-CimInstance Win32_Processor | Measure-Object LoadPercentage -Average).Average)%"
"""),
    T("disk_space", "فضای دیسک‌ها", C_INFO, "فضای آزاد/کل همه پارتیشن‌ها",
      r"""
Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=3' | Select-Object DeviceID,VolumeName,@{n='Free(GB)';e={[math]::Round($_.FreeSpace/1GB,1)}},@{n='Total(GB)';e={[math]::Round($_.Size/1GB,1)}},@{n='Free%';e={[int](100*$_.FreeSpace/$_.Size)}} | Format-Table -AutoSize | Out-String -Width 220
"""),
    T("big_files", "بزرگ‌ترین فایل‌های یک مسیر", C_INFO,
      "۲۰ فایل بزرگ داخل مسیر (بازگشتی) — «دیسک چرا پر شده؟»؛ روی مسیرهای بزرگ ممکن است کند باشد",
      r"""
$p='%%PATH%%'
if(-not (Test-Path -LiteralPath $p)){ "مسیر وجود ندارد: $p" } else {
  Get-ChildItem -LiteralPath $p -Recurse -File -Force -ErrorAction SilentlyContinue | Sort-Object Length -Descending | Select-Object -First 20 @{n='MB';e={[int]($_.Length/1MB)}},LastWriteTime,FullName | Format-Table -AutoSize | Out-String -Width 260
}
""",
      params=[P("PATH", "مسیر (مثال: C:\\Users)", "C:\\Users", pattern=r"[A-Za-z]:\\[^'`\"<>|*?]{0,200}|[A-Za-z]:\\?", required=True)],
      timeout=180),
    T("installed_apps", "نرم‌افزارهای نصب‌شده", C_INFO,
      "لیست نرم‌افزارها (مرتب‌شده، حداکثر ۳۰۰) با نسخه و ناشر؛ با فیلتر نام قابل جستجو است",
      r"""
$paths='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$f='%%FILTER%%'
$a=@(Get-ItemProperty $paths -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -and $_.DisplayName -like "*$f*" } | Sort-Object DisplayName | Select-Object -First 300 DisplayName,DisplayVersion,Publisher,InstallDate)
"Count: $($a.Count)"
$a | Format-Table -AutoSize | Out-String -Width 220
""",
      params=[P("FILTER", "بخشی از نام نرم‌افزار (خالی = همه)", "")]),
    T("software_versions", "نسخه‌ی مرورگرها و Office", C_INFO,
      "نسخه‌ی Chrome، Edge، Firefox، Word و Excel — برای پیدا کردن نسخه‌های قدیمی و آسیب‌پذیر",
      r"""
$apps=[ordered]@{ 'Chrome'='chrome.exe'; 'Edge'='msedge.exe'; 'Firefox'='firefox.exe'; 'Word'='winword.exe'; 'Excel'='excel.exe'; 'Outlook'='outlook.exe' }
$bases='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths'
foreach($n in $apps.Keys){
  $ver=$null
  foreach($b in $bases){
    if($ver){ break }
    $p=(Get-ItemProperty "$b\$($apps[$n])" -ErrorAction SilentlyContinue).'(default)'
    if($p){ $p=$p.Trim('"'); if(Test-Path -LiteralPath $p){ $ver=(Get-Item -LiteralPath $p).VersionInfo.ProductVersion } }
  }
  if($ver){ "{0,-9} {1}" -f $n,$ver } else { "{0,-9} (not installed)" -f $n }
}
$c2r=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Office\ClickToRun\Configuration' -ErrorAction SilentlyContinue).VersionToReport
if($c2r){ "Office Click-to-Run build: $c2r" }
"""),
    T("windows_updates", "آخرین آپدیت‌های ویندوز", C_INFO, "۱۰ آپدیت آخر نصب‌شده",
      r"""
Get-HotFix | Sort-Object InstalledOn -Descending | Select-Object -First 10 HotFixID,Description,InstalledOn,InstalledBy | Format-Table -AutoSize | Out-String -Width 220
"""),
    T("windows_license", "وضعیت فعال‌سازی ویندوز", C_INFO,
      "Licensed / Grace / Notification و پنج رقم آخر کلید — برای پیدا کردن ویندوزهای فعال‌نشده",
      r"""
$s=@{0='Unlicensed';1='Licensed';2='OOBGrace';3='OOTGrace';4='NonGenuineGrace';5='Notification';6='ExtendedGrace'}
Get-CimInstance SoftwareLicensingProduct -Filter "PartialProductKey IS NOT NULL AND ApplicationID='55c92734-d682-4d71-983e-d6ec3f16059f'" | ForEach-Object {
  [pscustomobject]@{ Product=$_.Name; Status=$s[[int]$_.LicenseStatus]; KeyEnds=$_.PartialProductKey; GraceMin=$_.GracePeriodRemaining }
} | Format-List | Out-String -Width 220
"""),
    T("who_used_pc", "چه کسانی از این سیستم استفاده کرده‌اند؟", C_INFO,
      "کاربر پشت سیستم، سشن‌های فعال/RDP و آخرین استفاده‌ی هر پروفایل",
      r"""
"=== کاربر کنسول ==="
(Get-CimInstance Win32_ComputerSystem).UserName
"=== سشن‌ها (quser) ==="
quser 2>$null
if($LASTEXITCODE -ne 0){ "(سشن فعالی وجود ندارد)" }
"=== پروفایل‌ها (آخرین استفاده) ==="
Get-CimInstance Win32_UserProfile | Where-Object { -not $_.Special } | Select-Object @{n='User';e={Split-Path $_.LocalPath -Leaf}},LastUseTime,Loaded | Sort-Object LastUseTime -Descending | Format-Table -AutoSize | Out-String -Width 220
"""),
    T("systeminfo_cmd", "systeminfo کامل (CMD)", C_INFO,
      "خروجی کامل systeminfo — ممکن است ۳۰ ثانیه طول بکشد", "systeminfo", shell="cmd", timeout=120),

    # ================= سخت‌افزار و سلامت =================
    T("health_score", "⭐ امتیاز سلامت سیستم (۰ تا ۱۰۰)", C_HW,
      "۱۲ بررسی در یک نگاه: دیسک، RAM، آپ‌تایم، ری‌استارت معلق، فایروال، آنتی‌ویروس، آپدیت، SMART، سرویس‌ها، خطاهای سیستم",
      r"""
$ErrorActionPreference='SilentlyContinue'
$score=100; $rep=@()
$os=Get-CimInstance Win32_OperatingSystem
$c=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
$dp=[int](100*$c.FreeSpace/$c.Size)
if($dp -lt 10){$score-=25;$rep+="❌ فضای آزاد C: فقط $dp%"}elseif($dp -lt 20){$score-=10;$rep+="⚠️ فضای آزاد C: $dp%"}else{$rep+="✅ فضای آزاد C: $dp%"}
$rp=[int](100*$os.FreePhysicalMemory/$os.TotalVisibleMemorySize)
if($rp -lt 8){$score-=10;$rep+="❌ RAM آزاد فقط $rp%"}elseif($rp -lt 15){$score-=5;$rep+="⚠️ RAM آزاد $rp%"}else{$rep+="✅ RAM آزاد $rp%"}
$ud=[int](((Get-Date)-$os.LastBootUpTime).TotalDays)
if($ud -gt 30){$score-=10;$rep+="⚠️ $ud روز از آخرین ریبوت گذشته"}elseif($ud -gt 14){$score-=4;$rep+="⚠️ $ud روز از آخرین ریبوت گذشته"}else{$rep+="✅ آپ‌تایم $ud روز"}
$pr=(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')
if($pr){$score-=8;$rep+="⚠️ ری‌استارت در انتظار است"}else{$rep+="✅ ری‌استارت معلقی وجود ندارد"}
$fw=@(Get-NetFirewallProfile | Where-Object { -not $_.Enabled })
if($fw.Count){$score-=15;$rep+="❌ فایروال غیرفعال: $($fw.Name -join ', ')"}else{$rep+="✅ فایروال در هر سه پروفایل فعال است"}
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
if($avOn){$rep+="✅ آنتی‌ویروس فعال: $av"}elseif($av){$score-=12;$rep+="⚠️ آنتی‌ویروس نصب است ولی غیرفعال/متوقف: $av"}else{$score-=20;$rep+="❌ آنتی‌ویروس شناسایی نشد"}
$hf=Get-HotFix | Where-Object InstalledOn | Sort-Object InstalledOn -Descending | Select-Object -First 1
if($hf){ $age=[int](((Get-Date)-$hf.InstalledOn).TotalDays); if($age -gt 90){$score-=15;$rep+="❌ آخرین آپدیت $age روز پیش نصب شده"}elseif($age -gt 45){$score-=7;$rep+="⚠️ آخرین آپدیت $age روز پیش نصب شده"}else{$rep+="✅ آخرین آپدیت $age روز پیش نصب شده"} } else { $rep+="⚠️ تاریخ آپدیت‌ها مشخص نیست" }
$bad=@(Get-PhysicalDisk | Where-Object { $_.HealthStatus -ne 'Healthy' })
if($bad.Count){$score-=25;$rep+="❌ دیسک ناسالم: $($bad.FriendlyName -join ', ')"}else{$rep+="✅ سلامت دیسک‌ها (SMART)"}
$sv=@(Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | Where-Object { $_.Name -notmatch 'gupdate|edgeupdate|sppsvc|RemoteRegistry|TrustedInstaller|MapsBroker|CDPSvc|wbengine|BITS|ShellHWDetection|clr_optimization' })
if($sv.Count -gt 3){$score-=5;$rep+="⚠️ $($sv.Count) سرویس Automatic متوقف است: $((($sv | Select-Object -First 5).Name) -join ', ')"}else{$rep+="✅ سرویس‌های خودکار سالم‌اند"}
$ec=@(Get-WinEvent -FilterHashtable @{LogName='System';Level=1,2;StartTime=(Get-Date).AddDays(-1)} -ErrorAction SilentlyContinue).Count
if($ec -gt 60){$score-=8;$rep+="❌ $ec خطای سیستمی در ۲۴ ساعت اخیر"}elseif($ec -gt 20){$score-=3;$rep+="⚠️ $ec خطای سیستمی در ۲۴ ساعت اخیر"}else{$rep+="✅ $ec خطای سیستمی در ۲۴ ساعت اخیر"}
$w=Get-Service W32Time
if($w.Status -ne 'Running'){$score-=3;$rep+="⚠️ سرویس زمان (W32Time) متوقف است"}
if($score -lt 0){$score=0}
$g=if($score -ge 90){'عالی'}elseif($score -ge 75){'خوب'}elseif($score -ge 60){'نیازمند توجه'}else{'بحرانی'}
"==== $env:COMPUTERNAME ===="
$rep
""
"امتیاز سلامت: $score / 100  —  $g"
""", timeout=90),
    T("hardware_inventory", "مشخصات سخت‌افزار (برای انبارداری/اموال)", C_HW,
      "سازنده، مدل، سریال BIOS، CPU، ماژول‌های RAM، دیسک‌ها، کارت گرافیک و مانیتورها",
      r"""
$ErrorActionPreference='SilentlyContinue'
$cs=Get-CimInstance Win32_ComputerSystem; $bios=Get-CimInstance Win32_BIOS; $cpu=Get-CimInstance Win32_Processor | Select-Object -First 1; $bb=Get-CimInstance Win32_BaseBoard
"Manufacturer : $($cs.Manufacturer)"
"Model        : $($cs.Model)"
"Serial(BIOS) : $($bios.SerialNumber)"
"BIOS         : $($bios.SMBIOSBIOSVersion)  $($bios.ReleaseDate)"
"Board        : $($bb.Manufacturer) $($bb.Product)"
"CPU          : $($cpu.Name.Trim())  cores=$($cpu.NumberOfCores) threads=$($cpu.NumberOfLogicalProcessors)"
"--- RAM ---"
Get-CimInstance Win32_PhysicalMemory | Select-Object BankLabel,@{n='GB';e={$_.Capacity/1GB}},Speed,Manufacturer,PartNumber | Format-Table -AutoSize | Out-String -Width 220
"--- Disks ---"
Get-CimInstance Win32_DiskDrive | Select-Object Model,@{n='GB';e={[math]::Round($_.Size/1GB)}},InterfaceType,SerialNumber | Format-Table -AutoSize | Out-String -Width 220
"--- GPU ---"
Get-CimInstance Win32_VideoController | Select-Object Name,DriverVersion,@{n='VRAM(MB)';e={[math]::Round($_.AdapterRAM/1MB)}} | Format-Table -AutoSize | Out-String -Width 220
"--- Monitors ---"
Get-CimInstance -Namespace root/wmi -ClassName WmiMonitorID | ForEach-Object {
  [pscustomobject]@{ Name=(-join ($_.UserFriendlyName | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })); Serial=(-join ($_.SerialNumberID | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })); Year=$_.YearOfManufacture }
} | Format-Table -AutoSize | Out-String -Width 220
"""),
    T("disk_health", "سلامت دیسک‌ها (SMART، دما، فرسودگی)", C_HW,
      "وضعیت Healthy/Warning، نوع SSD/HDD، دما، درصد فرسودگی، ساعت کارکرد و خطاهای خواندن/نوشتن",
      r"""
$ErrorActionPreference='SilentlyContinue'
Get-PhysicalDisk | Select-Object FriendlyName,MediaType,@{n='GB';e={[math]::Round($_.Size/1GB)}},HealthStatus,OperationalStatus | Format-Table -AutoSize | Out-String -Width 220
"--- Reliability counters ---"
$rows=foreach($d in Get-PhysicalDisk){
  $r=$d | Get-StorageReliabilityCounter
  if($r){ [pscustomobject]@{ Disk=$d.FriendlyName; 'Temp(C)'=$r.Temperature; 'Wear%'=$r.Wear; PowerOnHours=$r.PowerOnHours; ReadErrors=$r.ReadErrorsTotal; WriteErrors=$r.WriteErrorsTotal } }
}
$t=[string]($rows | Format-Table -AutoSize | Out-String -Width 220)
if($t.Trim()){ $t } else { "(شمارنده‌ی قابلیت اطمینان در این دیسک/ماشین مجازی در دسترس نیست)" }
"""),
    T("battery_health", "سلامت باتری لپ‌تاپ", C_HW,
      "درصد شارژ، وضعیت و میزان فرسودگی باتری (ظرفیت فعلی نسبت به طراحی)",
      r"""
$ErrorActionPreference='SilentlyContinue'
$b=Get-CimInstance Win32_Battery | Select-Object -First 1
if(-not $b){ "باتری یافت نشد (احتمالاً سیستم دسکتاپ است)" } else {
  "Charge : $($b.EstimatedChargeRemaining)%   Status code: $($b.BatteryStatus)  (1=روی باتری, 2=روی برق)"
  $d=Get-CimInstance -Namespace root/wmi -ClassName BatteryStaticData | Select-Object -First 1 -ExpandProperty DesignedCapacity
  $f=Get-CimInstance -Namespace root/wmi -ClassName BatteryFullChargedCapacity | Select-Object -First 1 -ExpandProperty FullChargedCapacity
  if($d -and $f){ "Design : $d mWh   Full now: $f mWh   Health: $([math]::Round(100*$f/$d))%" } else { "(اطلاعات ظرفیت باتری در دسترس نیست)" }
}
"""),

    # ================= امنیت =================
    T("security_audit", "⭐ ممیزی امنیتی سریع (امتیاز ۰ تا ۱۰۰)", C_SEC,
      "فایروال، SMBv1، RDP/NLA، UAC، Guest، ورود خودکار، ادمین‌های محلی، کاربر بدون رمز، BitLocker، آنتی‌ویروس، NTLMv1",
      r"""
$ErrorActionPreference='SilentlyContinue'
$score=100; $rep=@()
$fw=@(Get-NetFirewallProfile | Where-Object { -not $_.Enabled })
if($fw.Count){$score-=15;$rep+="❌ فایروال غیرفعال: $($fw.Name -join ', ')"}else{$rep+="✅ فایروال در همه‌ی پروفایل‌ها فعال است"}
$s1=(Get-SmbServerConfiguration).EnableSMB1Protocol
if($s1){$score-=20;$rep+="❌ SMBv1 فعال است (آسیب‌پذیر به EternalBlue/WannaCry)"}else{$rep+="✅ SMBv1 غیرفعال است"}
$ts='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$rdp=((Get-ItemProperty $ts).fDenyTSConnections -eq 0)
$nla=((Get-ItemProperty "$ts\WinStations\RDP-Tcp").UserAuthentication -eq 1)
if($rdp -and -not $nla){$score-=15;$rep+="❌ RDP فعال است و NLA خاموش است"}elseif($rdp){$score-=3;$rep+="⚠️ RDP فعال است (NLA روشن)"}else{$rep+="✅ RDP غیرفعال است"}
$uac=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
if($uac -eq 1){$rep+="✅ UAC فعال است"}else{$score-=15;$rep+="❌ UAC غیرفعال است"}
$g=Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
if($g -and $g.Enabled){$score-=10;$rep+="❌ حساب Guest فعال است"}else{$rep+="✅ حساب Guest غیرفعال است"}
$wl=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
if($wl.AutoAdminLogon -eq '1'){$score-=20;$rep+="❌ ورود خودکار (AutoAdminLogon) فعال است"+$(if($wl.DefaultPassword){' و رمز در رجیستری ذخیره شده!'}else{''})}else{$rep+="✅ ورود خودکار غیرفعال است"}
$ad=@(Get-LocalGroupMember -SID 'S-1-5-32-544')
if($ad.Count -gt 4){$score-=8;$rep+="⚠️ $($ad.Count) عضو در Administrators محلی: $($ad.Name -join ', ')"}else{$rep+="✅ تعداد ادمین‌های محلی: $($ad.Count)"}
$np=@(Get-LocalUser | Where-Object { $_.Enabled -and -not $_.PasswordRequired })
if($np.Count){$score-=15;$rep+="❌ کاربر فعال بدون الزام رمز: $($np.Name -join ', ')"}else{$rep+="✅ همه‌ی کاربران محلی فعال رمز دارند"}
$bl=Get-BitLockerVolume -MountPoint 'C:'
if($bl -and $bl.ProtectionStatus -eq 'On'){$rep+="✅ BitLocker روی C: فعال است"}else{$score-=5;$rep+="⚠️ BitLocker روی C: فعال نیست"}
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
if($avOn){$rep+="✅ آنتی‌ویروس فعال: $av"}elseif($av){$score-=10;$rep+="⚠️ آنتی‌ویروس نصب است ولی غیرفعال/متوقف: $av"}else{$score-=15;$rep+="❌ آنتی‌ویروس شناسایی نشد"}
$lm=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa').LmCompatibilityLevel
if($lm -ne $null -and $lm -lt 3){$score-=5;$rep+="⚠️ NTLMv1/LM مجاز است (LmCompatibilityLevel=$lm)"}else{$rep+="✅ سطح سازگاری NTLM مناسب است"}
if($score -lt 0){$score=0}
$gr=if($score -ge 90){'عالی'}elseif($score -ge 75){'خوب'}elseif($score -ge 60){'نیازمند توجه'}else{'پرریسک'}
"==== $env:COMPUTERNAME ===="
$rep
""
"امتیاز امنیتی: $score / 100  —  $gr"
""", timeout=90),
    T("local_admins", "ادمین‌های محلی", C_SEC,
      "اعضای گروه Administrators محلی — بررسی دسترسی‌های غیرعادی",
      r"""
try { Get-LocalGroupMember -SID 'S-1-5-32-544' | Select-Object Name,PrincipalSource,ObjectClass | Format-Table -AutoSize | Out-String -Width 220 } catch { net localgroup Administrators }
"""),
    T("local_users", "کاربران محلی", C_SEC,
      "یوزرهای محلی: فعال/غیرفعال، الزام رمز، آخرین تغییر رمز و آخرین ورود",
      r"""
Get-LocalUser | Select-Object Name,Enabled,PasswordRequired,PasswordLastSet,PasswordExpires,LastLogon,Description | Format-Table -AutoSize | Out-String -Width 260
"""),
    T("startup_items", "Startup ها (نقاط ورود پایداری)", C_SEC,
      "Startup همه‌ی کاربران (Win32_StartupCommand)، کلیدهای Run/RunOnce و پوشه‌های Startup — مکان‌های رایج پایداری بدافزار",
      r"""
"=== Win32_StartupCommand (همه‌ی کاربران) ==="
Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User | Format-Table -AutoSize -Wrap | Out-String -Width 260
"=== HKLM Run / RunOnce ==="
foreach($k in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run','HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'){
  $p=Get-ItemProperty $k -ErrorAction SilentlyContinue
  if($p){ "[$k]"; $p.PSObject.Properties | Where-Object { $_.Name -notlike 'PS*' } | ForEach-Object { "  $($_.Name) = $($_.Value)" } }
}
"=== Startup folders ==="
Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Startup" -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
Get-ChildItem 'C:\Users\*\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup' -ErrorAction SilentlyContinue | Select-Object -ExpandProperty FullName
"""),
    T("scheduled_tasks", "Scheduled Taskهای غیرمایکروسافتی", C_SEC,
      r"تسک‌های زمان‌بندی خارج از مسیر \Microsoft به‌همراه برنامه‌ی اجرایی — رایج‌ترین مکان پایداری بدافزار",
      r"""
Get-ScheduledTask | Where-Object { $_.TaskPath -notlike '\Microsoft*' } | Select-Object State,TaskPath,TaskName,@{n='Run';e={($_.Actions | Select-Object -First 1).Execute}},@{n='Args';e={($_.Actions | Select-Object -First 1).Arguments}} | Sort-Object TaskPath | Format-Table -AutoSize | Out-String -Width 260
"""),
    T("suspicious_procs", "پروسه‌های مشکوک (از مسیرهای قابل‌نوشتن)", C_SEC,
      "پروسه‌هایی که از AppData/Temp/Downloads/Public/ProgramData اجرا می‌شوند + وضعیت امضای دیجیتال (NotSigned در ابتدای لیست)",
      r"""
$bad='\\AppData\\|\\Temp\\|\\Downloads\\|\\Users\\Public\\|\\ProgramData\\'
$rows=foreach($p in (Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Path -and $_.Path -match $bad })){
  $s=Get-AuthenticodeSignature -FilePath $p.Path -ErrorAction SilentlyContinue
  [pscustomobject]@{ PID=$p.Id; Name=$p.ProcessName; Signature=$s.Status; Signer=($s.SignerCertificate.Subject -replace '^.*?CN=([^,]+).*$','$1'); Path=$p.Path }
}
$t=[string]($rows | Sort-Object Signature | Format-Table -AutoSize | Out-String -Width 260)
if($t.Trim()){ $t } else { "پروسه‌ای از مسیرهای مشکوک پیدا نشد ✅" }
""", timeout=120),
    T("recent_exes", "فایل‌های اجرایی/اسکریپت تازه‌ساخته", C_SEC,
      "exe/dll/bat/ps1/vbs/js/msi/lnk ساخته‌شده در N روز اخیر در Downloads، Desktop، Temp و ProgramData — بررسی نفوذ؛ ممکن است کند باشد",
      r"""
$since=(Get-Date).AddDays(-%%DAYS%%)
$roots='C:\Users\*\Downloads','C:\Users\*\Desktop','C:\Users\*\AppData\Local\Temp','C:\Users\Public','C:\ProgramData','C:\Windows\Temp'
$r=Get-ChildItem -Path $roots -Recurse -Force -File -Include *.exe,*.dll,*.scr,*.bat,*.cmd,*.ps1,*.vbs,*.js,*.jar,*.msi,*.lnk -ErrorAction SilentlyContinue | Where-Object { $_.CreationTime -gt $since } | Sort-Object CreationTime -Descending | Select-Object -First 60 CreationTime,@{n='KB';e={[int]($_.Length/1KB)}},FullName
$t=[string]($r | Format-Table -AutoSize | Out-String -Width 260)
if($t.Trim()){ $t } else { "فایل جدیدی در %%DAYS%% روز اخیر پیدا نشد ✅" }
""",
      params=[P("DAYS", "چند روز اخیر؟", "7", pattern=r"\d{1,3}", required=True)], timeout=240),
    T("listening_ports", "پورت‌های در حال Listen + پروسه", C_SEC,
      "سرویس‌هایی که روی این سیستم پورت باز کرده‌اند — پورت ناشناخته = بررسی کنید",
      r"""
Get-NetTCPConnection -State Listen | Sort-Object LocalPort | ForEach-Object {
  $p=Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
  [pscustomobject]@{ Port=$_.LocalPort; Addr=$_.LocalAddress; PID=$_.OwningProcess; Process=$p.ProcessName; Path=$p.Path }
} | Format-Table -AutoSize | Out-String -Width 260
"""),
    T("net_connections", "اتصالات شبکه + پروسه مالک", C_SEC,
      "اتصال‌های TCP برقرار به‌همراه نام پروسه — شناسایی C2/ترافیک مشکوک",
      r"""
Get-NetTCPConnection -State Established | ForEach-Object {
  $p = Get-Process -Id $_.OwningProcess -ErrorAction SilentlyContinue
  [pscustomobject]@{ Local="$($_.LocalAddress):$($_.LocalPort)"; Remote="$($_.RemoteAddress):$($_.RemotePort)"; PID=$_.OwningProcess; Proc=$p.ProcessName }
} | Sort-Object Remote | Format-Table -AutoSize | Out-String -Width 220
"""),
    T("usb_history", "تاریخچه فلش/USB", C_SEC,
      "فلش‌های وصل‌شده‌ی فعلی، تاریخچه‌ی کامل USBSTOR با سریال و آخرین زمان اتصال، و وضعیت سیاست‌های مسدودسازی",
      r"""
$ErrorActionPreference='SilentlyContinue'
"=== USB storage وصل‌شده در همین لحظه ==="
$now=Get-PnpDevice -PresentOnly -Class DiskDrive | Where-Object { $_.InstanceId -like 'USBSTOR*' } | Select-Object FriendlyName,Status,InstanceId
$t=[string]($now | Format-Table -AutoSize | Out-String -Width 220)
if($t.Trim()){ $t } else { "(هیچ فلش/هارد USB وصل نیست)" }
"=== تاریخچه‌ی USBSTOR (همه‌ی دستگاه‌هایی که تا حالا وصل شده‌اند) ==="
$rows=foreach($cls in Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Enum\USBSTOR'){
  foreach($dev in Get-ChildItem $cls.PSPath){
    $p=Get-ItemProperty $dev.PSPath
    $last=$null
    $iid='USBSTOR\' + $cls.PSChildName + '\' + $dev.PSChildName
    $last=(Get-PnpDeviceProperty -InstanceId $iid -KeyName 'DEVPKEY_Device_LastArrivalDate' -ErrorAction SilentlyContinue).Data
    [pscustomobject]@{ Name=$p.FriendlyName; Serial=$dev.PSChildName; LastConnected=$last; Model=$cls.PSChildName }
  }
}
$t=[string]($rows | Sort-Object LastConnected -Descending | Format-Table -AutoSize | Out-String -Width 260)
if($t.Trim()){ $t } else { "(هیچ سابقه‌ای در USBSTOR یافت نشد)" }
"=== سیاست‌ها ==="
$s=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR').Start
"USBSTOR Start = $s   (3 = مجاز، 4 = مسدود)"
$w=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies').WriteProtect
"WriteProtect  = $w   (1 = فقط‌خواندنی)"
""", timeout=90),
    T("bitlocker", "وضعیت BitLocker", C_SEC, "وضعیت رمزنگاری درایوها (روی نسخه‌های حرفه‌ای)",
      r"""
try { Get-BitLockerVolume | Select-Object MountPoint,VolumeStatus,ProtectionStatus,EncryptionPercentage,EncryptionMethod | Format-Table -AutoSize | Out-String -Width 220 } catch { "BitLocker در این سیستم در دسترس نیست: $($_.Exception.Message)" }
"""),
    T("firewall_status", "وضعیت فایروال", C_SEC, "وضعیت سه پروفایل فایروال ویندوز و رفتار پیش‌فرض ورودی/خروجی",
      r"""
Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | Format-Table -AutoSize | Out-String -Width 220
"""),
    T("av_status", "وضعیت آنتی‌ویروس (کاسپرسکی / Defender)", C_SEC,
      "محصولات ثبت‌شده در Security Center با وضعیت روشن/خاموش و به‌روز بودن، سرویس‌ها و پروسه‌های کاسپرسکی، و نتیجه‌ی نهایی: کدام آنتی‌ویروس واقعاً فعال است (Defender در حالت passive نادیده گرفته می‌شود)",
      r"""
$ErrorActionPreference='SilentlyContinue'
'--- Registered AntiVirus (Security Center) ---'
Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName,@{n='Enabled';e={($_.productState -band 0x1000) -ne 0}},@{n='SignaturesOutdated';e={($_.productState -band 0x10) -ne 0}},productState,timestamp | Format-Table -AutoSize | Out-String -Width 220
'--- Kaspersky services ---'
Get-Service | Where-Object {$_.DisplayName -match 'Kaspersky|klnagent|kavf' -or $_.Name -match '^(AVP|KAVFS|klnagent)'} | Select-Object Status,Name,DisplayName | Format-Table -AutoSize | Out-String -Width 220
'--- Kaspersky processes ---'
Get-Process | Where-Object {$_.ProcessName -match 'kav|kln|avp'} | Select-Object Id,ProcessName | Format-Table -AutoSize | Out-String -Width 220
'--- Windows Defender ---'
$mp=Get-MpComputerStatus
if($mp){ "AMServiceEnabled=$($mp.AMServiceEnabled)  RealTimeProtection=$($mp.RealTimeProtectionEnabled)  PassiveMode=$($mp.AMRunningMode)" } else { '(Defender در دسترس نیست)' }
'--- نتیجه ---'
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

if($avOn){ "✅ آنتی‌ویروس فعال: $av" } elseif($av){ "⚠️ نصب است ولی غیرفعال/متوقف: $av" } else { "❌ آنتی‌ویروسی شناسایی نشد" }
"""),
    T("smb_security", "امنیت SMB (SMBv1، امضا، رمزنگاری)", C_SEC,
      "آیا SMBv1 (راه نفوذ WannaCry) خاموش است؟ امضا و رمزنگاری SMB فعال است؟",
      r"""
$c=Get-SmbServerConfiguration
"SMBv1 server enabled : $($c.EnableSMB1Protocol)   (باید False باشد)"
"SMBv2/3 enabled      : $($c.EnableSMB2Protocol)"
"Require signing      : $($c.RequireSecuritySignature)"
"Encrypt data         : $($c.EncryptData)"
$f=Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -ErrorAction SilentlyContinue
"SMB1 Windows feature : $($f.State)"
"Client require signing: $((Get-SmbClientConfiguration).RequireSecuritySignature)"
""", timeout=90),
    T("rdp_status", "وضعیت Remote Desktop (RDP)", C_SEC,
      "فعال/غیرفعال، NLA، پورت، اعضای Remote Desktop Users و سشن‌های فعال",
      r"""
$ts='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$deny=(Get-ItemProperty $ts).fDenyTSConnections
$rt=Get-ItemProperty "$ts\WinStations\RDP-Tcp"
"RDP enabled  : $(if($deny -eq 0){'YES'}else{'no'})"
"NLA required : $(if($rt.UserAuthentication -eq 1){'yes'}else{'NO (ضعیف)'})"
"Port         : $($rt.PortNumber)"
'--- Remote Desktop Users ---'
try { Get-LocalGroupMember -SID 'S-1-5-32-555' | Select-Object Name,ObjectClass | Format-Table -AutoSize | Out-String -Width 220 } catch { '(در دسترس نیست)' }
'--- Sessions ---'
quser 2>$null
if($LASTEXITCODE -ne 0){ '(سشن فعالی نیست)' }
"""),
    T("cert_expiring", "گواهی‌های در شرف انقضا", C_SEC,
      "گواهی‌های Local Machine\\My که تا N روز دیگر منقضی می‌شوند (یا منقضی شده‌اند)",
      r"""
$lim=(Get-Date).AddDays(%%DAYS%%)
$r=Get-ChildItem Cert:\LocalMachine\My | Where-Object { $_.NotAfter -lt $lim } | Sort-Object NotAfter | Select-Object NotAfter,@{n='Expired';e={$_.NotAfter -lt (Get-Date)}},Subject,Thumbprint
$t=[string]($r | Format-Table -AutoSize | Out-String -Width 260)
if($t.Trim()){ $t } else { "گواهی در حال انقضایی پیدا نشد ✅" }
""",
      params=[P("DAYS", "تا چند روز دیگر؟", "60", pattern=r"\d{1,4}", required=True)]),
]
