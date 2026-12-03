<#
====================================================================
 invoke_user_screenshot.ps1
 ADMIN-SIDE wrapper: runs get_user_screenshot.ps1 on one or many
 clients through WinRM and saves the captured PNG(s) locally.

 USAGE (run from this folder):
     .\invoke_user_screenshot.ps1 -ComputerName PC-012
     .\invoke_user_screenshot.ps1 -ComputerName PC-012,PC-033 -TargetUser "SMRW0\a.petrov"
     .\invoke_user_screenshot.ps1 -ComputerName (Get-Content pcs.txt) -Credential (Get-Credential)

 The PNG is saved as
     SCREENSHOT_<computer>_<user>_<timestamp>.png
 into -OutFolder (default: .\Screenshots next to the current directory).

 The client needs WinRM (TCP 5985) reachable, PowerShell 3.0+, and
 the account you pass needs local admin rights on the client.
 Locked/disconnected sessions yield a black image - see the header
 of get_user_screenshot.ps1 for details.
====================================================================
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string[]]$ComputerName,
    [string]$OutFolder    = (Join-Path $PWD 'Screenshots'),
    [string]$RemoteScript = (Join-Path $PSScriptRoot 'get_user_screenshot.ps1'),
    [string]$TargetUser   = '',                                  # 'DOMAIN\user' - empty = all logged-on users
    [int]  $TimeoutSec    = 30,
    [pscredential]$Credential
)

$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $RemoteScript)) { throw "Remote script not found: $RemoteScript" }
$sb = [scriptblock]::Create((Get-Content -LiteralPath $RemoteScript -Raw))
New-Item -ItemType Directory -Path $OutFolder -Force | Out-Null

$all = @()
foreach ($c in $ComputerName) {
    $c = "$c".Trim(); if (-not $c) { continue }
    Write-Host "==> $c ..." -ForegroundColor Cyan
    try {
        $p = @{
            ComputerName = $c
            ScriptBlock  = $sb
            ArgumentList = $TargetUser, 'C:\ProgramData\WinRM-Temp\screenshots', $TimeoutSec
            ErrorAction  = 'Stop'
        }
        if ($Credential) { $p['Credential'] = $Credential }
        $r = Invoke-Command @p

        foreach ($x in @($r)) {
            if ($x.Success -and @($x.Chunks).Count -gt 0) {
                $name = [IO.Path]::GetFileName($x.LocalFile)
                $dest = Join-Path $OutFolder $name
                [IO.File]::WriteAllBytes($dest, [Convert]::FromBase64String((-join @($x.Chunks))))
                Write-Host ("    OK   {0}  session {1}  {2:N0} KB  ->  {3}" -f $x.User, $x.SessionId, ($x.SizeBytes / 1KB), $dest) -ForegroundColor Green
            } else {
                Write-Host ("    FAIL {0}: {1}" -f $x.User, $x.Message) -ForegroundColor Yellow
            }
            $all += $x
        }
    } catch {
        Write-Host ("    ERROR {0}" -f $_.Exception.Message) -ForegroundColor Red
    }
}

$ok  = @($all | Where-Object { $_.Success }).Count
Write-Host ""
Write-Host ("Done: {0} captured, {1} failed/skipped. Folder: {2}" -f $ok, (@($all).Count - $ok), $OutFolder) -ForegroundColor Cyan
