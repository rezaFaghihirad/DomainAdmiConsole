"""تسک‌های آماده‌ی داخلی (بخش ۲: لاگ‌ها، شبکه و دامین، نگهداری، عملیات حساس)."""
from .tasks_data import (C_DANGER, C_LOG, C_MAINT, C_NET, P, T)

# الگوی امن برای نام میزبان/آی‌پی (مناسب CMD هم هست)
HOST_RE = r"[A-Za-z0-9][A-Za-z0-9._\-]{0,253}"

TASKS = [
    # ================= تحلیل لاگ و رخدادها =================
    T("logon_history", "آخرین لاگین‌های موفق (4624)", C_LOG,
      "۱۵ ورود موفق Interactive/RDP/Unlock با نام کاربر و IP مبدأ — نیازمند روشن بودن Audit Logon",
      r"""
$xp="*[System[EventID=4624]] and *[EventData[(Data[@Name='LogonType']='2' or Data[@Name='LogonType']='7' or Data[@Name='LogonType']='10' or Data[@Name='LogonType']='11')]]"
$ev=@(Get-WinEvent -LogName Security -FilterXPath $xp -MaxEvents 15 -ErrorAction SilentlyContinue)
if(-not $ev.Count){ "رویدادی پیدا نشد (Audit Logon خاموش است یا دسترسی به لاگ Security نیست)" } else {
  $ev | ForEach-Object {
    $x=[xml]$_.ToXml(); $d=@{}
    foreach($n in $x.Event.EventData.Data){ $d[$n.Name]=$n.'#text' }
    [pscustomobject]@{ Time=$_.TimeCreated; User="$($d.TargetDomainName)\$($d.TargetUserName)"; Type=$d.LogonType; IP=$d.IpAddress }
  } | Format-Table -AutoSize | Out-String -Width 220
  "Type: 2=Console  7=Unlock  10=RDP  11=Cached"
}
"""),
    T("failed_logons", "لاگین‌های ناموفق (4625)", C_LOG,
      "۱۵ تلاش ورود ناموفق آخر با نام کاربر، مبدأ و کد دلیل — بررسی حدس رمز/حمله",
      r"""
$ev=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4625} -MaxEvents 15 -ErrorAction SilentlyContinue)
if(-not $ev.Count){ "رویدادی پیدا نشد (ورود ناموفقی نبوده، یا Audit خاموش است)" } else {
  $ev | Select-Object @{n='Time';e={$_.TimeCreated}},@{n='User';e={$_.Properties[5].Value}},@{n='Workstation';e={$_.Properties[13].Value}},@{n='SrcIP';e={$_.Properties[19].Value}},@{n='Type';e={$_.Properties[10].Value}},@{n='SubStatus';e={$_.Properties[9].Value}} | Format-Table -AutoSize | Out-String -Width 220
  "SubStatus: 0xC000006A=رمز اشتباه  0xC0000064=کاربر ناموجود  0xC0000234=قفل‌شده  0xC0000072=غیرفعال (حروف بزرگ/کوچک مهم نیست)"
}
"""),
    T("rdp_logons", "ورودهای RDP اخیر (آی‌پی مبدأ)", C_LOG,
      "۲۰ احراز هویت RDP آخر از لاگ RemoteConnectionManager — چه کسی از کجا وصل شده",
      r"""
$ev=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-TerminalServices-RemoteConnectionManager/Operational';Id=1149} -MaxEvents 20 -ErrorAction SilentlyContinue)
if(-not $ev.Count){ "هیچ ورود RDP ثبت نشده است" } else {
  $ev | Select-Object @{n='Time';e={$_.TimeCreated}},@{n='User';e={"$($_.Properties[1].Value)\$($_.Properties[0].Value)"}},@{n='SourceIP';e={$_.Properties[2].Value}} | Format-Table -AutoSize | Out-String -Width 220
}
"""),
    T("account_changes", "تغییرات حساس حساب‌ها (۳۰ روز)", C_LOG,
      "ساخت/حذف کاربر، ریست رمز، افزوده شدن به گروه‌های محلی (مثل Administrators) — نشانه‌ی دسترسی غیرمجاز",
      r"""
$names=@{4720='کاربر ساخته شد';4722='کاربر فعال شد';4724='ریست رمز';4726='کاربر حذف شد';4732='عضو گروه شد';4733='از گروه حذف شد';4738='کاربر تغییر کرد'}
$ev=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=4720,4722,4724,4726,4732,4733,4738;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 60 -ErrorAction SilentlyContinue)
if(-not $ev.Count){ "رویدادی در ۳۰ روز اخیر پیدا نشد (یا Audit Account Management خاموش است)" } else {
  $ev | ForEach-Object {
    $x=[xml]$_.ToXml(); $d=@{}
    foreach($n in $x.Event.EventData.Data){ $d[$n.Name]=$n.'#text' }
    $tg=$d.TargetUserName; if($d.MemberName){ $tg="$($d.MemberName)  ->  $($d.TargetUserName)" }
    [pscustomobject]@{ Time=$_.TimeCreated; Id=$_.Id; What=$names[[int]$_.Id]; Target=$tg; By="$($d.SubjectDomainName)\$($d.SubjectUserName)" }
  } | Format-Table -AutoSize | Out-String -Width 220
}
"""),
    T("log_cleared", "پاک‌شدن لاگ‌ها (نشانه‌ی نفوذ)", C_LOG,
      "رویدادهای 1102 (پاک‌شدن لاگ Security) و 104 (پاک‌شدن لاگ System) در ۹۰ روز اخیر — مهاجم‌ها اغلب ردپا را پاک می‌کنند",
      r"""
$a=@(Get-WinEvent -FilterHashtable @{LogName='Security';Id=1102;StartTime=(Get-Date).AddDays(-90)} -ErrorAction SilentlyContinue)
$b=@(Get-WinEvent -FilterHashtable @{LogName='System';Id=104;StartTime=(Get-Date).AddDays(-90)} -ErrorAction SilentlyContinue)
$all=@($a)+@($b)
if(-not $all.Count){ "هیچ مورد پاک‌شدن لاگی در ۹۰ روز اخیر ثبت نشده ✅" } else {
  "⚠️ $($all.Count) رویداد پاک‌شدن لاگ پیدا شد:"
  $all | Select-Object TimeCreated,LogName,Id,@{n='Message';e={($_.Message -split "`n")[0]}} | Format-Table -AutoSize -Wrap | Out-String -Width 220
}
"""),
    T("event_errors", "خطاهای سیستم (گروه‌بندی‌شده)", C_LOG,
      "Critical/Error لاگ System و Application در N ساعت اخیر، گروه‌بندی بر اساس منبع و کد — ریشه‌ی مشکل در یک نگاه",
      r"""
$since=(Get-Date).AddHours(-%%HOURS%%)
$ev=@(Get-WinEvent -FilterHashtable @{LogName='System','Application';Level=1,2;StartTime=$since} -ErrorAction SilentlyContinue)
if(-not $ev.Count){ "هیچ خطای Critical/Error در %%HOURS%% ساعت اخیر ثبت نشده ✅" } else {
  "مجموع: $($ev.Count) رویداد"
  $ev | Group-Object ProviderName,Id | Sort-Object Count -Descending | Select-Object -First 12 Count,@{n='Provider, ID';e={$_.Name}},@{n='نمونه پیام';e={($_.Group[0].Message -split "`n")[0]}} | Format-Table -AutoSize -Wrap | Out-String -Width 220
}
""",
      params=[P("HOURS", "چند ساعت اخیر؟", "24", pattern=r"\d{1,4}", required=True)], timeout=90),
    T("app_crashes", "برنامه‌هایی که کرش کرده‌اند", C_LOG,
      "رویداد 1000 (Application Error) در N روز اخیر، گروه‌بندی بر اساس برنامه و ماژول معیوب",
      r"""
$ev=@(Get-WinEvent -FilterHashtable @{LogName='Application';Id=1000;StartTime=(Get-Date).AddDays(-%%DAYS%%)} -ErrorAction SilentlyContinue)
if(-not $ev.Count){ "کرشی در %%DAYS%% روز اخیر ثبت نشده ✅" } else {
  $ev | ForEach-Object { [pscustomobject]@{ App=$_.Properties[0].Value; Version=$_.Properties[1].Value; Module=$_.Properties[3].Value; Time=$_.TimeCreated } } | Group-Object App,Module | Sort-Object Count -Descending | Select-Object -First 12 Count,@{n='App, Module';e={$_.Name}},@{n='Last';e={($_.Group | Select-Object -First 1).Time}} | Format-Table -AutoSize | Out-String -Width 220
}
""",
      params=[P("DAYS", "چند روز اخیر؟", "7", pattern=r"\d{1,3}", required=True)]),
    T("bsod_history", "خاموشی ناگهانی و BSOD", C_LOG,
      "Kernel-Power 41، خاموشی غیرعادی 6008، BugCheck 1001 در ۳۰ روز اخیر + فایل‌های Minidump",
      r"""
$m=@{41='ریبوت ناگهانی (Kernel-Power)';6008='خاموشی غیرمنتظره';1001='BugCheck / BSOD';6005='بوت (شروع سرویس لاگ)';6006='خاموشی عادی'}
$ev=@(Get-WinEvent -FilterHashtable @{LogName='System';Id=41,6008,1001,6005,6006;StartTime=(Get-Date).AddDays(-30)} -MaxEvents 40 -ErrorAction SilentlyContinue)
if(-not $ev.Count){ "رویدادی ثبت نشده" } else {
  $ev | Select-Object TimeCreated,Id,@{n='Meaning';e={$m[[int]$_.Id]}} | Format-Table -AutoSize | Out-String -Width 220
}
"--- Minidump files ---"
$d=@(Get-ChildItem 'C:\Windows\Minidump' -ErrorAction SilentlyContinue)
if($d.Count){ $d | Select-Object Name,Length,LastWriteTime | Format-Table -AutoSize | Out-String -Width 220 } else { "(هیچ Minidump ای وجود ندارد)" }
"""),

    # ================= شبکه و دامین =================
    T("ip_summary", "خلاصه‌ی شبکه (IP، گیت‌وی، DNS، MAC)", C_NET,
      "مرتب‌تر و کوتاه‌تر از ipconfig /all؛ برای هر کارت شبکه‌ی متصل",
      r"""
Get-NetIPConfiguration | ForEach-Object {
  $a=Get-NetAdapter -InterfaceIndex $_.InterfaceIndex -ErrorAction SilentlyContinue
  "[$($_.InterfaceAlias)] $($_.InterfaceDescription)"
  "   IPv4    : $($_.IPv4Address.IPAddress -join ', ')"
  "   Gateway : $($_.IPv4DefaultGateway.NextHop -join ', ')"
  "   DNS     : $($_.DNSServer.ServerAddresses -join ', ')"
  "   MAC     : $($a.MacAddress)    Speed: $($a.LinkSpeed)"
}
"""),
    T("ipconfig_cmd", "ipconfig /all (CMD)", C_NET, "پیکربندی کامل شبکه (IP، DNS، MAC)",
      "ipconfig /all", shell="cmd"),
    T("netstat_cmd", "netstat -ano (CMD)", C_NET, "جدول اتصالات شبکه با PID",
      "netstat -ano", shell="cmd"),
    T("net_shares", "اشتراک‌ها و درایوهای شبکه", C_NET, "SMB shareهای محلی و درایوهای mapped",
      r"""
'--- Local Shares ---'
Get-SmbShare | Select-Object Name,Path,Description | Format-Table -AutoSize | Out-String -Width 220
'--- Mapped Drives ---'
Get-SmbMapping | Select-Object LocalPath,RemotePath,Status | Format-Table -AutoSize | Out-String -Width 220
"""),
    T("smb_sessions", "چه کسی به این سیستم وصل است؟ (SMB)", C_NET,
      "سشن‌های SMB ورودی و فایل‌های بازشده روی این سیستم — برای پیدا کردن «چه کسی فایل را قفل کرده؟»",
      r"""
'=== Sessions ==='
$s=[string](Get-SmbSession | Select-Object ClientComputerName,ClientUserName,NumOpens,SecondsIdle | Format-Table -AutoSize | Out-String -Width 220)
if($s.Trim()){ $s } else { '(سشنی نیست)' }
'=== Open files ==='
$o=[string](Get-SmbOpenFile | Select-Object ClientComputerName,ClientUserName,Path | Format-Table -AutoSize | Out-String -Width 260)
if($o.Trim()){ $o } else { '(فایل بازی نیست)' }
"""),
    T("dns_flush", "خالی‌کردن کش DNS (CMD)", C_NET, "flushdns + registerdns برای رفع مشکلات resolve",
      "ipconfig /flushdns & ipconfig /registerdns", shell="cmd"),
    T("ping_test", "Ping از سمت کلاینت", C_NET,
      "آیا این کلاینت به مقصد می‌رسد؟ (۴ بسته) — مثلاً اینترنت، سرور فایل، دامین‌کنترلر",
      r"""
try { Test-Connection -ComputerName '%%HOST%%' -Count %%COUNT%% -ErrorAction Stop | Select-Object Address,IPV4Address,ResponseTime,BufferSize | Format-Table -AutoSize | Out-String -Width 220 } catch { "خطا: $($_.Exception.Message)" }
""",
      params=[P("HOST", "آدرس یا نام مقصد", "8.8.8.8", pattern=HOST_RE, required=True),
              P("COUNT", "تعداد بسته", "4", pattern=r"[1-9]\d?", required=True)], timeout=90),
    T("port_test", "تست اتصال به پورت (از سمت کلاینت)", C_NET,
      "آیا این کلاینت می‌تواند به HOST:PORT وصل شود؟ مثلاً فایروال/سرویس را عیب‌یابی کنید (445، 3389، 443، 1433…)",
      r"""
$ProgressPreference='SilentlyContinue'
$r=Test-NetConnection -ComputerName '%%HOST%%' -Port %%PORT%% -WarningAction SilentlyContinue
$r | Select-Object ComputerName,RemoteAddress,RemotePort,TcpTestSucceeded,SourceAddress,InterfaceAlias | Format-List | Out-String -Width 220
if($r.TcpTestSucceeded){ "✅ اتصال برقرار شد" } else { "❌ اتصال برقرار نشد (فایروال، سرویس خاموش یا مسیر شبکه)" }
""",
      params=[P("HOST", "آدرس یا نام مقصد", "", pattern=HOST_RE, required=True),
              P("PORT", "شماره پورت", "445", pattern=r"\d{1,5}", required=True)], timeout=90),
    T("dns_lookup", "تست DNS (Resolve)", C_NET,
      "نام را با DNS کلاینت (یا سرور دلخواه) resolve می‌کند — بررسی مشکل نام‌گذاری",
      r"""
try {
  if('%%SERVER%%' -ne ''){ Resolve-DnsName -Name '%%NAME%%' -Server '%%SERVER%%' -ErrorAction Stop | Format-Table -AutoSize | Out-String -Width 220 }
  else { Resolve-DnsName -Name '%%NAME%%' -ErrorAction Stop | Format-Table -AutoSize | Out-String -Width 220 }
} catch { "خطا: $($_.Exception.Message)" }
""",
      params=[P("NAME", "نام برای resolve", "", pattern=HOST_RE, required=True),
              P("SERVER", "سرور DNS (اختیاری)", "", pattern=r"|" + HOST_RE)], timeout=60),
    T("hosts_proxy_dns", "فایل hosts، پروکسی و DNS", C_NET,
      "خطوط فعال فایل hosts (دستکاری بدافزار)، پروکسی WinHTTP و سرورهای DNS هر کارت",
      r"""
'=== hosts (خطوط فعال) ==='
$h=@(Get-Content "$env:SystemRoot\System32\drivers\etc\hosts" -ErrorAction SilentlyContinue | Where-Object { $_.Trim() -and -not $_.Trim().StartsWith('#') })
if($h.Count){ $h } else { '(خالی — حالت پیش‌فرض)' }
'=== WinHTTP proxy ==='
netsh winhttp show proxy
'=== DNS servers ==='
Get-DnsClientServerAddress -AddressFamily IPv4 | Where-Object { $_.ServerAddresses } | Select-Object InterfaceAlias,@{n='DNS';e={$_.ServerAddresses -join ', '}} | Format-Table -AutoSize | Out-String -Width 220
"""),
    T("domain_health", "سلامت ارتباط با دامین", C_NET,
      "Secure Channel، دامین‌کنترلر فعال و وضعیت trust — وقتی «رابطه‌ی اعتماد» خراب می‌شود یا لاگین دامین کار نمی‌کند",
      r"""
$dom=(Get-CimInstance Win32_ComputerSystem).Domain
"Domain        : $dom"
try { "SecureChannel : $(Test-ComputerSecureChannel -ErrorAction Stop)" } catch { "SecureChannel : ERROR - $($_.Exception.Message)" }
'--- DC locator ---'
nltest /dsgetdc:$dom
'--- Secure channel query ---'
nltest /sc_query:$dom
""", timeout=90),
    T("gpresult", "GPOهای اعمال‌شده روی کامپیوتر (CMD)", C_NET,
      "gpresult /scope computer — کدام GPOها و از کجا اعمال شده‌اند",
      "gpresult /scope computer /r", shell="cmd", timeout=90),
    T("gpupdate", "اعمال فوری GPO (gpupdate /force)", C_NET,
      "سیاست‌های گروهی را همین حالا دوباره می‌خواند و اعمال می‌کند",
      "echo N | gpupdate /force", shell="cmd", timeout=120),
    T("time_resync", "همگام‌سازی ساعت با دامین", C_NET,
      "w32tm /resync /force — وقتی خطای Kerberos «Clock skew» می‌گیرید",
      "w32tm /resync /force & w32tm /query /status", shell="cmd"),

    # ================= نگهداری و رفع مشکل =================
    T("services_running", "سرویس‌های در حال اجرا", C_MAINT, "لیست سرویس‌های Running",
      r"""
Get-Service | Where-Object Status -eq 'Running' | Sort-Object DisplayName | Select-Object DisplayName,Name,Status | Format-Table -AutoSize | Out-String -Width 220
"""),
    T("services_stopped_auto", "سرویس‌های Automatic که متوقف‌اند", C_MAINT,
      "سرویس‌هایی که باید خودکار بالا باشند ولی نیستند — اولین جای جست‌وجو برای «چیزی کار نمی‌کند»",
      r"""
Get-CimInstance Win32_Service -Filter "StartMode='Auto' AND State<>'Running'" | Select-Object Name,DisplayName,State,ExitCode | Sort-Object Name | Format-Table -AutoSize | Out-String -Width 220
"""),
    T("restart_service", "ری‌استارت یک سرویس", C_MAINT, "سرویس با نام مشخص را Restart می‌کند",
      r"""
try { Restart-Service -Name '%%SVC%%' -Force -ErrorAction Stop; Get-Service -Name '%%SVC%%' | Select-Object Name,Status | Format-Table -AutoSize | Out-String -Width 220 } catch { "خطا: $($_.Exception.Message)" }
""",
      params=[P("SVC", "نام سرویس (مثال: Spooler)", "", pattern=r"[\w.\-$ ]{1,80}", required=True)], timeout=90),
    T("pending_reboot", "ری‌استارت در انتظار؟", C_MAINT,
      "بررسی رجیستری CBS / Windows Update / تغییر نام فایل‌ها برای نیاز به راه‌اندازی مجدد",
      r"""
$rb=@()
if(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'){$rb+='CBS RebootPending'}
if(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'){$rb+='WU RebootRequired'}
if(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager' -Name PendingFileRenameOperations -ErrorAction SilentlyContinue){$rb+='PendingFileRenameOperations'}
if($rb){ "NEEDS REBOOT: $($rb -join ', ')" } else { "No pending reboot" }
"""),
    T("clear_temp", "پاک‌سازی فایل‌های Temp (همه‌ی کاربران)", C_MAINT,
      r"حذف فایل‌های قدیمی‌تر از N روز در C:\Windows\Temp و Temp همه‌ی پروفایل‌ها + گزارش فضای آزادشده",
      r"""
$cut=(Get-Date).AddDays(-%%DAYS%%)
$dirs=@('C:\Windows\Temp') + @(Get-ChildItem 'C:\Users' -Directory -ErrorAction SilentlyContinue | ForEach-Object { Join-Path $_.FullName 'AppData\Local\Temp' })
$dirs=@($dirs | Where-Object { Test-Path -LiteralPath $_ })
$files=foreach($d in $dirs){ Get-ChildItem -LiteralPath $d -Recurse -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -lt $cut } }
$freed=0; $n=0
foreach($f in $files){
  try { $len=$f.Length; Remove-Item -LiteralPath $f.FullName -Force -ErrorAction Stop; $freed+=$len; $n++ } catch {}
}
"Deleted $n files, freed ~ $([math]::Round($freed/1MB,1)) MB (older than %%DAYS%% days) in $($dirs.Count) folders"
""",
      params=[P("DAYS", "فایل‌های قدیمی‌تر از چند روز؟", "3", pattern=r"\d{1,3}", required=True)], timeout=180),
    T("printers", "پرینترها و صف چاپ", C_MAINT,
      "لیست پرینترها و کارهای گیرکرده‌ی صف چاپ",
      r"""
'=== Printers ==='
Get-Printer | Select-Object Name,DriverName,PortName,PrinterStatus,Shared | Format-Table -AutoSize | Out-String -Width 220
'=== Jobs ==='
$j=@(Get-Printer | ForEach-Object { Get-PrintJob -PrinterName $_.Name -ErrorAction SilentlyContinue })
if($j.Count){ $j | Select-Object PrinterName,Id,DocumentName,UserName,JobStatus,SubmittedTime | Format-Table -AutoSize | Out-String -Width 220 } else { 'صف چاپ خالی است' }
"""),
    T("print_clear", "پاک‌کردن صف چاپ گیرکرده", C_MAINT,
      "Spooler را متوقف، فایل‌های صف را پاک و Spooler را دوباره روشن می‌کند (همه‌ی کارهای در صف چاپ لغو می‌شود)",
      r"""
Stop-Service -Name Spooler -Force -ErrorAction SilentlyContinue
Remove-Item "$env:SystemRoot\System32\spool\PRINTERS\*" -Force -ErrorAction SilentlyContinue
Start-Service -Name Spooler
"Spooler: $((Get-Service Spooler).Status)"
""", timeout=90),
    T("wu_status", "وضعیت و خطاهای Windows Update", C_MAINT,
      "سرویس‌های آپدیت + آخرین رویدادهای موفق/ناموفق نصب (19 و 20)",
      r"""
'=== Services ==='
Get-Service wuauserv,BITS,UsoSvc -ErrorAction SilentlyContinue | Select-Object Name,Status,StartType | Format-Table -AutoSize | Out-String -Width 220
'=== Last install events (19=موفق, 20=ناموفق) ==='
$e=@(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-WindowsUpdateClient/Operational';Id=19,20} -MaxEvents 15 -ErrorAction SilentlyContinue)
if($e.Count){ $e | Select-Object TimeCreated,Id,@{n='Message';e={($_.Message -split "`n")[0]}} | Format-Table -AutoSize -Wrap | Out-String -Width 220 } else { '(رویدادی یافت نشد)' }
""", timeout=90),
    T("dism_check", "بررسی سلامت ایمیج ویندوز (DISM)", C_MAINT,
      "DISM /CheckHealth — سریع بررسی می‌کند فایل‌های سیستمی خراب علامت‌گذاری شده‌اند یا نه",
      "DISM /Online /Cleanup-Image /CheckHealth", shell="cmd", timeout=180),
    T("winrm_status", "وضعیت WinRM روی کلاینت", C_MAINT,
      "سرویس WinRM و Listenerها — برای عیب‌یابی خود اتصال ریموت",
      r"""
Get-Service WinRM | Select-Object Status,Name,StartType | Format-Table -AutoSize | Out-String -Width 220
winrm enumerate winrm/config/listener
winrm get winrm/config/service/auth
"""),
    T("send_message", "ارسال پیام (پاپ‌آپ) به کاربر پشت سیستم", C_MAINT,
      "یک پنجره‌ی پیام روی صفحه‌ی همه‌ی سشن‌های فعال نشان می‌دهد (msg.exe — روی ویندوز Home نیست؛ متن فارسی را یک بار تست کنید)",
      r"""
if(-not (Get-Command msg.exe -ErrorAction SilentlyContinue)){ 'msg.exe روی این ویندوز موجود نیست' } else {
  msg * /TIME:%%SEC%% '%%TEXT%%'
  "Exit code: $LASTEXITCODE   (0 = پیام ارسال شد)"
}
""",
      params=[P("TEXT", "متن پیام", "لطفاً کارهای خود را ذخیره کنید؛ سیستم به‌زودی ری‌استارت می‌شود.", pattern=r"[^'`\"\r\n]{1,200}", required=True),
              P("SEC", "مدت نمایش (ثانیه)", "60", pattern=r"\d{1,4}", required=True)]),
    T("shutdown_cancel", "لغو ری‌استارت/خاموشی زمان‌بندی‌شده", C_MAINT,
      "اگر قبلاً «ری‌استارت با تأخیر» را زده‌اید، با این تسک لغو می‌شود",
      "shutdown /a", shell="cmd"),

    # ================= عملیات حساس =================
    T("kill_process", "بستن پروسه (Kill)", C_DANGER,
      "با PID یا نام پروسه — اگر هر دو خالی باشد فقط لیست پروسه‌ها را نشان می‌دهد",
      r"""
$t=$null
if('%%PID%%' -ne ''){ $t=Get-Process -Id %%PID%% -ErrorAction SilentlyContinue }
if(-not $t -and '%%NAME%%' -ne ''){ $t=Get-Process -Name '%%NAME%%' -ErrorAction SilentlyContinue }
if(-not $t){ $like = Get-Process | Where-Object {$_.ProcessName -like '*%%NAME%%*'} | Select-Object Id,ProcessName; if($like){ "پروسه دقیق پیدا نشد. موارد مشابه:"; $like | Format-Table -AutoSize | Out-String -Width 220 } else { "پروسه پیدا نشد" } }
else { $t | ForEach-Object { "Killed: $($_.ProcessName) ($($_.Id))" }; $t | Stop-Process -Force }
""", danger=True,
      params=[P("PID", "PID (اختیاری)", "", pattern=r"\d{0,10}"),
              P("NAME", "نام پروسه (اختیاری، مثال: notepad)", "", pattern=r"[\w.\-]{0,80}")]),
    T("logoff_user", "خارج‌کردن سشن کاربر (Logoff)", C_DANGER,
      "اگر شناسه سشن خالی باشد فقط لیست سشن‌ها (quser) نمایش داده می‌شود",
      r"""
if('%%SESSION%%' -eq ''){ quser } else { logoff %%SESSION%%; "Session %%SESSION%% logged off" }
""", danger=True,
      params=[P("SESSION", "ID یا نام سشن (خالی = فقط لیست)", "", pattern=r"[\w.\-]{0,40}")]),
    T("restart_client", "ری‌استارت کلاینت", C_DANGER,
      "سیستم را Force-Restart می‌کند؛ ممکن است خروجی دستور دریافت نشود",
      "Restart-Computer -Force -ErrorAction Stop", danger=True),
    T("restart_delayed", "ری‌استارت با تأخیر و پیام به کاربر", C_DANGER,
      "بعد از N ثانیه ری‌استارت می‌کند و همان لحظه پیام روی صفحه‌ی کاربر نشان می‌دهد؛ با «لغو ری‌استارت» قابل‌توقف است",
      r"""
shutdown /r /t %%SEC%% /c '%%TEXT%%'
"Restart scheduled in %%SEC%% seconds (exit $LASTEXITCODE)"
""", danger=True,
      params=[P("SEC", "تأخیر (ثانیه)", "300", pattern=r"\d{1,5}", required=True),
              P("TEXT", "پیام برای کاربر", "سیستم برای به‌روزرسانی به‌زودی ری‌استارت می‌شود؛ کارهای خود را ذخیره کنید.", pattern=r"[^'`\"\r\n]{1,200}", required=True)]),
    T("shutdown_client", "خاموش‌کردن کلاینت", C_DANGER,
      "سیستم را Force-Shutdown می‌کند؛ ممکن است خروجی دستور دریافت نشود",
      "Stop-Computer -Force -ErrorAction Stop", danger=True),
    T("rdp_shadow_enable", "فعال‌کردن سیاست RDP Shadow (کنترل صفحه‌ی کاربر)", C_DANGER,
      "اجازه می‌دهد ادمین با mstsc /shadow صفحه‌ی کاربر را ببیند/کنترل کند. ۱=کنترل با اجازه‌ی کاربر، ۲=کنترل بدون اجازه، ۳=فقط مشاهده با اجازه، ۴=فقط مشاهده بدون اجازه. (اگر GPO همین کلید را مدیریت می‌کند، GPO غالب است)",
      r"""
$k='HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
if(-not (Test-Path $k)){ New-Item -Path $k -Force | Out-Null }
Set-ItemProperty -Path $k -Name Shadow -Value %%MODE%% -Type DWord
Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue
"Shadow policy = $((Get-ItemProperty $k).Shadow)   (1=کنترل با اجازه، 2=کنترل بدون اجازه، 3=مشاهده با اجازه، 4=مشاهده بدون اجازه)"
""", danger=True,
      params=[P("MODE", "حالت (۱ تا ۴)", "1", pattern=r"[1-4]", required=True)]),
    T("rdp_shadow_disable", "غیرفعال‌کردن سیاست RDP Shadow", C_DANGER,
      "کلید سیاست Shadow را حذف می‌کند (Shadow روی حالت پیش‌فرض ویندوز برمی‌گردد)",
      r"""
Remove-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -Name Shadow -ErrorAction SilentlyContinue
"Shadow policy = $((Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -ErrorAction SilentlyContinue).Shadow)   (خالی = پیش‌فرض)"
""", danger=True),
    T("vnc_firewall", "قانون فایروال UltraVNC (فقط IPهای مجاز)", C_DANGER,
      "قانون ورودی TCP برای پورت‌های VNC را فقط برای IP/زیرشبکه‌ی مجاز باز می‌کند (مثلاً IP کامپیوتر ادمین‌ها). قانون‌های قبلی هم‌نام «UltraVNC Server» (که همه را مجاز می‌کردند) حذف می‌شوند. مقدار LocalSubnet یعنی همان زیرشبکه‌ی کلاینت.",
      r"""
$ports=@('%%PORTS%%' -split ',')
$remote=@('%%REMOTE%%' -split ',')
foreach($n in 'UltraVNC Server','UltraVNC Server (DCC)'){ Get-NetFirewallRule -DisplayName $n -ErrorAction SilentlyContinue | Remove-NetFirewallRule }
New-NetFirewallRule -DisplayName 'UltraVNC Server (DCC)' -Direction Inbound -Protocol TCP -LocalPort $ports -RemoteAddress $remote -Action Allow -Profile Any | Out-Null
"Rule set: ports=$($ports -join ',')  allowed-from=$($remote -join ',')"
Get-NetFirewallRule -DisplayName 'UltraVNC Server (DCC)' | Get-NetFirewallAddressFilter | Select-Object RemoteAddress | Format-List | Out-String
""", danger=True,
      params=[P("PORTS", "پورت‌ها (با ویرگول)", "5900,5901", pattern=r"\d{4,5}(,\d{4,5}){0,5}", required=True),
              P("REMOTE", "IP/زیرشبکه‌ی مجاز (با ویرگول؛ مثال 172.22.12.0/24,172.22.12.28 یا LocalSubnet)", "LocalSubnet",
                pattern=r"[0-9A-Za-z.:/\-]+(,[0-9A-Za-z.:/\-]+){0,10}", required=True)]),
    T("usb_block", "مسدودسازی فلش/هارد USB (ذخیره‌ساز)", C_DANGER,
      "USBSTOR را غیرفعال می‌کند (موس/کیبورد/پرینتر USB ادامه می‌دهند). فلش‌هایی که همین الان وصل‌اند تا جداشدن و وصل‌مجدد باز می‌مانند",
      r"""
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' -Name Start -Value 4 -Type DWord
"USBSTOR Start = $((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR').Start)   (4 = ذخیره‌ساز USB مسدود شد)"
""", danger=True),
    T("usb_unblock", "آزادسازی فلش/هارد USB", C_DANGER,
      "USBSTOR را دوباره فعال می‌کند (Start=3)",
      r"""
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' -Name Start -Value 3 -Type DWord
"USBSTOR Start = $((Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR').Start)   (3 = ذخیره‌ساز USB مجاز)"
""", danger=True),
    T("usb_readonly", "حالت فقط‌خواندنی برای USB", C_DANGER,
      "۱ = نوشتن روی فلش ممنوع (کپی از سیستم به فلش بسته می‌شود، خواندن آزاد است)؛ ۰ = برگشت به حالت عادی",
      r"""
$k='HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies'
if(-not (Test-Path $k)){ New-Item -Path $k -Force | Out-Null }
Set-ItemProperty -Path $k -Name WriteProtect -Value %%WP%% -Type DWord
"WriteProtect = $((Get-ItemProperty $k).WriteProtect)"
""", danger=True,
      params=[P("WP", "۱ = فقط‌خواندنی، ۰ = عادی", "1", pattern=r"[01]", required=True)]),
    T("rdp_enable", "فعال‌کردن Remote Desktop (با NLA)", C_DANGER,
      "RDP را روشن، NLA را اجباری و قانون فایروال Remote Desktop را فعال می‌کند",
      r"""
$ts='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
Set-ItemProperty -Path $ts -Name fDenyTSConnections -Value 0 -Type DWord
Set-ItemProperty -Path "$ts\WinStations\RDP-Tcp" -Name UserAuthentication -Value 1 -Type DWord
Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue
"RDP enabled = $((Get-ItemProperty $ts).fDenyTSConnections -eq 0)   NLA = $((Get-ItemProperty "$ts\WinStations\RDP-Tcp").UserAuthentication)"
""", danger=True),
    T("rdp_disable", "غیرفعال‌کردن Remote Desktop", C_DANGER,
      "RDP را خاموش و قانون فایروال آن را غیرفعال می‌کند",
      r"""
$ts='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
Set-ItemProperty -Path $ts -Name fDenyTSConnections -Value 1 -Type DWord
Disable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue
"RDP enabled = $((Get-ItemProperty $ts).fDenyTSConnections -eq 0)"
""", danger=True),
]
