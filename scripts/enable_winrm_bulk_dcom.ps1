#Requires -RunAsAdministrator
<#
=====================================================================
  فعال‌سازی گروهی WinRM بدون ری‌استارت — از طریق DCOM/RPC (بدون KSC)
---------------------------------------------------------------------
  سناریو: GPO Startup هنوز اجرا نشده چون ماشین‌ها ری‌استارت نشده‌اند.
  این اسکریپت روی هر ماشینِ روشنِ دامنه، با WMI/DCOM (پورت 135) یک
  پروسه‌ی powershell می‌سازد که enable-winrm.ps1 را از NETLOGON اجرا
  می‌کند. با psexec فرق دارد: هیچ سرویس اضافه‌ای روی کلاینت نصب و
  هیچ فایلی کپی نمی‌شود؛ کاسپرسکی هم چیزی برای شناسایی ندارد.

  اجرا از سرور کنسول (172.22.12.28) با اکانت دامین‌ادمین:

    # اول فقط ۲-۳ ماشین برای تست:
    .\enable_winrm_bulk_dcom.ps1 -ListFile .\hosts-test.txt

    # دیدن وضعیت بدون هیچ تغییری (گزارش فقط):
    .\enable_winrm_bulk_dcom.ps1 -ListOnly

    # کل دامنه، بدون DCها:
    .\enable_winrm_bulk_dcom.ps1 -ExcludeDC

  hosts-test.txt: هر خط یک FQDN، مثل: abyati-hc1.smrw.local
  خروجی جدول + فایل CSV در مسیر %TEMP%\winrm_bulk_result.csv
=====================================================================
#>
param(
    [string]$ListFile      = '',
    [string]$ScriptPath    = '\\smrw.local\NETLOGON\enable-winrm.ps1',
    [int]$VerifyDelaySec   = 25,
    [int]$PortTimeoutMs    = 1500,
    [switch]$ExcludeDC,
    [switch]$ListOnly,
    [string]$CsvPath       = "$env:TEMP\winrm_bulk_result.csv"
)

$ErrorActionPreference = 'Continue'

function Test-Port {
    param([string]$Computer, [int]$Port)
    $c = New-Object System.Net.Sockets.TcpClient
    try {
        $ar = $c.BeginConnect($Computer, $Port, $null, $null)
        if ($ar.AsyncWaitHandle.WaitOne($PortTimeoutMs) -and $c.Connected) { return $true }
        return $false
    } catch { return $false }
    finally { $c.Close() }
}

# ---------- ۱) ساخت لیست ماشین‌ها ----------
if ($ListFile) {
    $targets = Get-Content $ListFile | Where-Object { $_.Trim() } |
        ForEach-Object { [pscustomobject]@{ FQDN = $_.Trim().ToLower(); UAC = 0 } }
    Write-Host "لیست از فایل $ListFile خوانده شد: $($targets.Count) ماشین"
} else {
    Write-Host 'خواندن لیست کامپیوترهای فعال دامنه از AD (ADSI)...'
    $searcher = New-Object System.DirectoryServices.DirectorySearcher
    $searcher.Filter = '(&(objectClass=computer)(!(userAccountControl:1.2.840.113556.1.4.803:=2)))'
    $searcher.PageSize = 1000
    [void]$searcher.PropertiesToLoad.Add('dnsHostName')
    [void]$searcher.PropertiesToLoad.Add('userAccountControl')
    $targets = @()
    foreach ($r in $searcher.FindAll()) {
        $fqdn = ($r.Properties['dnshostname'] | Select-Object -First 1)
        $uac  = [int]($r.Properties['useraccountcontrol'] | Select-Object -First 1)
        if ($fqdn) { $targets += [pscustomobject]@{ FQDN = $fqdn.ToLower(); UAC = $uac } }
    }
    $searcher.Dispose()
    Write-Host "از AD: $($targets.Count) کامپیوتر فعال"
}

if ($ExcludeDC) {
    $before = $targets.Count
    $targets = $targets | Where-Object { -not ($_.UAC -band 8192) }   # bit SERVER_TRUST_ACCOUNT
    Write-Host "$($before - $targets.Count) دامین‌کنترلر از لیست حذف شد (-ExcludeDC)"
}

# ---------- ۲) پیش‌بینی قبل از هر تغییری ----------
$plan = @()
foreach ($t in $targets) {
    if (Test-Port $t.FQDN 5985)          { $plan += [pscustomobject]@{ Host=$t.FQDN; Action='SKIP'; Note='قبلاً فعال' } }
    elseif (Test-Port $t.FQDN 135)       { $plan += [pscustomobject]@{ Host=$t.FQDN; Action='RUN';  Note='آنلاین' } }
    else                                 { $plan += [pscustomobject]@{ Host=$t.FQDN; Action='SKIP'; Note='خاموش/در دسترس نیست' } }
}

$online  = @($plan | Where-Object Action -eq 'RUN')
$green   = @($plan | Where-Object Note -eq 'قبلاً فعال')
$offline = @($plan | Where-Object Note -eq 'خاموش/در دسترس نیست')

Write-Host ''
Write-Host ('مجموع: {0} | سبز از قبل: {1} | قابل فعال‌سازی: {2} | خاموش: {3}' -f `
    $plan.Count, $green.Count, $online.Count, $offline.Count) -ForegroundColor Cyan
Write-Host 'اسکریپت NETLOGON:', (Test-Port 'smrw.local' 445), '|' , $ScriptPath

if ($ListOnly) {
    $plan | Sort-Object Action, Host | Format-Table -AutoSize
    $plan | Export-Csv $CsvPath -NoTypeInformation -Encoding UTF8
    Write-Host "گزارش کامل: $CsvPath (هیچ تغییری اعمال نشد)"
    return
}

# ---------- ۳) اجرای اسکریپت روی ماشین‌های آنلاین ----------
if (-not (Test-Port 'smrw.local' 445)) {
    Write-Warning 'NETLOGON در دسترس نیست — اول Copy-Item enable-winrm.ps1 را انجام بده (پیام قبلی).'
    return
}

$exe = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
$cmd = "$exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File `"$ScriptPath`""
$spawned = @()

foreach ($t in $online) {
    try {
        $opt = New-CimSessionOption -Protocol DCOM
        $cs  = New-CimSession -ComputerName $t.Host -SessionOption $opt -OperationTimeoutSec 15 -ErrorAction Stop
        $rc  = Invoke-CimMethod -CimSession $cs -ClassName Win32_Process -MethodName Create `
                -Arguments @{ CommandLine = $cmd } -ErrorAction Stop
        $cs | Remove-CimSession
        if ($rc.ReturnValue -eq 0) {
            Write-Host "  ✅ $($t.Host): دستور ارسال شد (PID $($rc.ProcessId))" -ForegroundColor Green
            $spawned += $t.Host
        } else {
            $why = @{2='Access Denied';3='دسترسی کافی نیست';8='خطای ناشناخته';9='مسیر پیدا نشد';21='پارامتر نامعتبر'}["$($rc.ReturnValue)"]
            Write-Host "  ❌ $($t.Host): خطای WMI $($rc.ReturnValue) ($why)" -ForegroundColor Red
        }
    } catch {
        Write-Host "  ❌ $($t.Host): $($_.Exception.Message)" -ForegroundColor Red
    }
}

# ---------- ۴) تأیید بعد از چند ثانیه ----------
if ($spawned.Count -gt 0) {
    Write-Host "`nصبر $VerifyDelaySec ثانیه برای اجرای اسکریپت و بالا آمدن سرویس WinRM..." -ForegroundColor Cyan
    Start-Sleep -Seconds $VerifyDelaySec
    $verify = @()
    foreach ($h in $spawned) {
        $ok = Test-Port $h 5985
        $st = if ($ok) { 'سبز ✔ (پورت 5985 باز شد)' } else { 'هنوز بسته — بوت/GPO را چک کن' }
        $col = if ($ok) { 'Green' } else { 'Yellow' }
        Write-Host ("  {0,-40} {1}" -f $h, $st) -ForegroundColor $col
        $verify += [pscustomobject]@{ Host = $h; Port5985 = $ok }
    }
}

# ---------- ۵) خروجی نهایی ----------
$report = foreach ($p in $plan) {
    $v = $verify | Where-Object Host -eq $p.Host
    [pscustomobject]@{
        Host   = $p.Host
        Result = if ($v) { if ($v.Port5985) { 'فعال شد' } else { 'ارسال شد/تأیید نشد' } } else { $p.Note }
    }
}
$report | Export-Csv $CsvPath -NoTypeInformation -Encoding UTF8
Write-Host ''
Write-Host ('خلاصه: ارسال موفق به {0} ماشین؛ نتیجه‌ی تفصیلی: {1}' -f $spawned.Count, $CsvPath) -ForegroundColor Cyan
Write-Host 'نکته: ماشین‌های «خاموش» را GPO سر بوت بعدی می‌گیرد؛ نیازی به تلاش دوباره نیست.'
