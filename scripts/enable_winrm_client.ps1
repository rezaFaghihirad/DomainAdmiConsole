#Requires -RunAsAdministrator
<#
=====================================================================
  فعال‌سازی امن WinRM روی کلاینت دامین — کنسول مدیریت ریموت
---------------------------------------------------------------------
  روش اجرا:
    1) دستی: روی کلاینت با اکانت ادمین اجرا کنید
    2) GPO: Computer Configuration > Policies > Windows Settings >
       Scripts (Startup/Shutdown) > Startup > PowerShell script
    3) GPO (روش ترجیحی سیاست‌محور): بلافاصله بخش GPO در README را ببینید

  نکته کاسپرسکی: این اسکریپت فقط سرویس استاندارد ویندوز (WinRM) را
  فعال و قانون فایروال می‌سازد؛ هیچ فایل یا سرویس شخص ثالثی نصب
  نمی‌شود، پس چیزی برای شناسایی وجود ندارد.
=====================================================================
#>

$ErrorActionPreference = 'Stop'

# ✅ آیپی سرور کنسول (از PUBLIC_URL فایل .env) — فقط همین سرور اجازه‌ی اتصال WinRM دارد
# اگر آیپی کنسول عوض شد این خط را به‌روز کنید؛ چند مقدار با کاما: '172.22.12.28/32','10.5.0.5/32'
$ConsoleSource = '172.22.12.28/32'

# 0) اکانت سرویس مدیریت را در Administrators محلی بگذار (اگر از قبل عضو نیست)
#    (در فاز GPO همین کار را Restricted Groups سیاست‌محور انجام می‌دهد؛ اینجا برای فاز آزمایشی)
#    ⚠ روی Domain Controller این مرحله رد می‌شود: DC گروه محلی ندارد و افزودن به
#    BUILTIN\Administrators همان گروه دامین‌ادمین‌های دامنه است!
$ManagedAccount = 'SMRW0\svc-mgmt'
try { $isDC = (Get-CimInstance Win32_ComputerSystem).DomainRole -ge 4 } catch { $isDC = $false }
$alreadyIn = $false
try {
    $alreadyIn = [bool](Get-LocalGroupMember -Group Administrators -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -like '*svc-mgmt' })
} catch { $alreadyIn = $false }

if ($isDC) {
    Write-Host "==> این سیستم Domain Controller است؛ مرحله‌ی گروه محلی عمداً رد شد"
} elseif ($alreadyIn) {
    Write-Host "==> $ManagedAccount از قبل عضو Administrators محلی است"
} else {
    try {
        Add-LocalGroupMember -Group Administrators -Member $ManagedAccount -ErrorAction Stop
        Write-Host "==> $ManagedAccount به Administrators محلی اضافه شد"
    } catch {
        try { net localgroup Administrators $ManagedAccount /add > $null 2>&1 } catch {}
    }
}

Write-Host "==> فعال‌سازی WinRM روی $env:COMPUTERNAME"

# 1) سرویس WinRM: فعال + Automatic
Enable-PSRemoting -Force -SkipNetworkProfileCheck
Set-Service WinRM -StartupType Automatic
Start-Service WinRM -ErrorAction SilentlyContinue

# 2) سخت‌سازی: ترافیک رمزنشده ممنوع، Basic ممنوع، فقط Negotiate/Kerberos
#    اگر یکی از NICها پروفایل Public باشد، ویندوز همان خطای «WinRM firewall
#    exception ... Public» را می‌دهد؛ پیش‌فرضها همین حالا امن‌اند، پس خطا را
#    نادیده بگیر و ادامه بده تا بقیه‌ی مراحل اجرا شوند:
try {
    Set-Item WSMan:\localhost\Service\AllowUnencrypted -Value $false -ErrorAction Stop
    Set-Item WSMan:\localhost\Service\Auth\Basic -Value $false -ErrorAction Stop
    Set-Item WSMan:\localhost\Service\Auth\Kerberos -Value $true -ErrorAction Stop
    Set-Item WSMan:\localhost\Service\Auth\Negotiate -Value $true -ErrorAction Stop
    # سقف حافظه‌ی هر شل ریموت (MB) — روی ویندوزهای جدید این پراپرتی حذف شده؛ اگر وجود داشت ست کن
    if (Get-Item WSMan:\localhost\Service\MaxMemoryPerShellMB -ErrorAction SilentlyContinue) {
        Set-Item WSMan:\localhost\Service\MaxMemoryPerShellMB -Value 1024
    }
    winrm set winrm/config '@{MaxEnvelopeSizekb="500"}' | Out-Null
} catch {
    Write-Warning "سخت‌سازی WSMan کامل نشد (معمولاً NIC با پروفایل Public): $($_.Exception.Message)"
    Get-NetConnectionProfile | Format-Table Name, InterfaceAlias, NetworkCategory -AutoSize
}

# 3) فایروال: پورت 5985 فقط از محدوده‌ی سرور کنسول باز شود
Get-NetFirewallRule -DisplayName 'WinRM-Console-In' -ErrorAction SilentlyContinue |
    Remove-NetFirewallRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName 'WinRM-Console-In' `
    -Direction Inbound -Protocol TCP -LocalPort 5985 `
    -Action Allow -RemoteAddress $ConsoleSource -Profile Any | Out-Null

# 4) (اختیاری) اگر سرویس‌اکانت شما Domain Admin نیست، محدودیت UAC ریموت
#    برای اکانت‌های محلی باید برداشته شود — برای اکانت دامینِ عضو Administrators
#    لازم نیست:
# Set-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
#     -Name LocalAccountTokenFilterPolicy -Value 1 -Type DWord

# 5) (توصیه‌شده) لاگ کامل PowerShell برای پاسخگویی به SOC:
$psKey = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
if (-not (Test-Path $psKey)) { New-Item -Path $psKey -Force | Out-Null }
Set-ItemProperty -Path $psKey -Name EnableScriptBlockLogging -Value 1 -Type DWord

# نمایش نتیجه
$svc = Get-Service WinRM
Write-Host ("==> WinRM: {0} | Listener:" -f $svc.Status)
winrm enumerate winrm/config/listener
Write-Host "==> انجام شد. از سرور کنسول تست کنید: Test-NetConnection $env:COMPUTERNAME -Port 5985"
