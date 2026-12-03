<#
====================================================================
 get_user_screenshot.ps1
 Captures a screenshot of the interactive user's desktop on this
 machine. It is meant to be run REMOTELY (via WinRM / Invoke-Command)
 from the admin machine:

     Invoke-Command -ComputerName PC-012 -FilePath .\get_user_screenshot.ps1

 or use invoke_user_screenshot.ps1 (same folder) which calls it and
 saves the PNG locally on the admin machine.

 HOW IT WORKS
 WinRM (and KSC remote execution) run in session 0 and cannot see the
 desktop. This script therefore:
   1. finds the logged-on interactive user(s) (owner of explorer.exe)
   2. registers a one-shot Scheduled Task with LogonType=Interactive
      for that user, so the capture runs INSIDE the user's session
   3. reads the PNG back and returns it as chunked Base64
      (a single object over ~500 KB breaks WinRM's MaxEnvelopeSizekb;
      chunks of 150 KB stream fine with default settings)
 The full-resolution PNG also stays in -OutDir, so it can instead be
 pulled via the admin share (\\pc\c$\ProgramData\WinRM-Temp\...)
 or KSC "Get file from device".

 REQUIREMENTS / NOTES
 - Client needs PowerShell 3.0+ (Windows 8 / Server 2012 and later)
   and the caller needs local admin rights on the client.
 - The user's session must be ACTIVE: a locked workstation or a
   disconnected RDP session produces a black/blank image.
 - Nothing is installed and the task deletes itself after the run;
   the user may see a short console flash during capture.
 - The capture code is passed to powershell.exe as -EncodedCommand,
   so a machine-wide execution policy (e.g. AllSigned) cannot stop it.
====================================================================
#>
[CmdletBinding()]
param(
    [string]$TargetUser = '',                                    # 'DOMAIN\user' - empty = every user with a running explorer.exe
    [string]$OutDir     = 'C:\ProgramData\WinRM-Temp\screenshots',
    [int]  $TimeoutSec  = 30
)

$ErrorActionPreference = 'Stop'
$results = @()

# --- 0. output folder (the capture runs as the user and must be able to write here)
if (-not (Test-Path -LiteralPath $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
icacls $OutDir /grant '*S-1-5-32-545:(OI)(CI)M' | Out-Null       # BUILTIN\Users: Modify
Get-ChildItem -LiteralPath $OutDir -Filter 'SCREENSHOT_*.png' -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -lt (Get-Date).AddDays(-1) } |
    Remove-Item -Force -ErrorAction SilentlyContinue             # keep the folder tidy: drop captures older than 1 day

# --- 1. who is logged on interactively?
$owners = @()
foreach ($p in (Get-CimInstance Win32_Process -Filter "Name='explorer.exe'")) {
    try { $o = Invoke-CimMethod -InputObject $p -MethodName GetOwner } catch { $o = $null }
    if ($o -and $o.User) {
        $owners += [pscustomobject]@{ User = ('{0}\{1}' -f $o.Domain, $o.User); SessionId = $p.SessionId }
    }
}
$owners = @($owners | Sort-Object User -Unique)
if ($TargetUser) { $owners = @($owners | Where-Object { $_.User -ieq $TargetUser }) }

if (-not $owners.Count) {
    return [pscustomobject]@{
        Computer = $env:COMPUTERNAME; User = '(none)'; SessionId = $null
        Success = $false; Message = 'No interactive user is logged on (no explorer.exe found).'
        LocalFile = ''; SizeBytes = 0; Chunks = @()
    }
}

# --- 2. capture code that runs INSIDE the user's session
#        __OUT__ is replaced with the target PNG path before encoding
$captureCode = @'
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -Namespace W -Name U -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
[void][W.U]::SetProcessDPIAware()
$vs  = [System.Windows.Forms.SystemInformation]::VirtualScreen
$bmp = New-Object System.Drawing.Bitmap $vs.Width, $vs.Height
$g   = [System.Drawing.Graphics]::FromImage($bmp)
$g.CopyFromScreen($vs.X, $vs.Y, 0, 0, (New-Object System.Drawing.Size $vs.Width, $vs.Height))
$g.Dispose()
$bmp.Save('__OUT__', [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()
'@

foreach ($u in $owners) {
    $stamp    = Get-Date -Format 'yyyyMMdd-HHmmss'
    $safeUser = ($u.User -replace '[\\/:*?"<>|]', '_')
    $outPng   = Join-Path $OutDir ('SCREENSHOT_{0}_{1}_{2}.png' -f $env:COMPUTERNAME, $safeUser, $stamp)
    $taskName = 'WinRMScreen_' + [guid]::NewGuid().ToString('N').Substring(0, 12)

    $fail = { param($msg) [pscustomobject]@{
        Computer = $env:COMPUTERNAME; User = $u.User; SessionId = $u.SessionId
        Success = $false; Message = $msg; LocalFile = ''; SizeBytes = 0; Chunks = @()
    } }

    # --- 3. register + start the one-shot task in the user's session
    try {
        $code = $captureCode.Replace('__OUT__', $outPng)
        $enc  = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($code))

        $action    = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument ('-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -EncodedCommand ' + $enc)
        $principal = New-ScheduledTaskPrincipal -UserId $u.User -LogonType Interactive -RunLevel Limited
        $trigger   = New-ScheduledTaskTrigger -Once -At (Get-Date).AddSeconds(2)
        $settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 2)
        Register-ScheduledTask -TaskName $taskName -Action $action -Principal $principal -Trigger $trigger -Settings $settings -Force | Out-Null

        Start-ScheduledTask -TaskName $taskName
        $deadline = (Get-Date).AddSeconds($TimeoutSec)
        while (-not (Test-Path -LiteralPath $outPng) -and (Get-Date) -lt $deadline) { Start-Sleep -Milliseconds 500 }

        $last = $null
        try { $last = (Get-ScheduledTaskInfo -TaskName $taskName -ErrorAction Stop).LastTaskResult } catch {}
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    } catch {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
        $results += & $fail ('Task registration/start failed: ' + $_.Exception.Message)
        continue
    }

    # --- 4. read the PNG back, return it in 150 KB Base64 chunks
    if (Test-Path -LiteralPath $outPng) {
        $b64    = [Convert]::ToBase64String([IO.File]::ReadAllBytes($outPng))
        $chunks = @()
        for ($i = 0; $i -lt $b64.Length; $i += 150000) {
            $chunks += $b64.Substring($i, [Math]::Min(150000, $b64.Length - $i))
        }
        $results += [pscustomobject]@{
            Computer = $env:COMPUTERNAME; User = $u.User; SessionId = $u.SessionId
            Success = $true; Message = ''
            LocalFile = $outPng; SizeBytes = (Get-Item -LiteralPath $outPng).Length
            Chunks = $chunks
        }
    } else {
        $results += & $fail ("Capture did not produce a PNG (task LastTaskResult=$last). The session must be active and unlocked; retry in a few seconds.")
    }
}

$results
