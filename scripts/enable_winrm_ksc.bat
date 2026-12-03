@echo off
rem ============================================================
rem  KSC wrapper: enables WinRM on this client by running the
rem  domain script from NETLOGON. KSC "Run remote application"
rem  accepts only exe/bat, so this tiny bat is the launcher.
rem
rem  Why not "-File ... -ExecutionPolicy Bypass"? If a domain GPO
rem  sets the machine policy (e.g. AllSigned), the command-line
rem  switch is ignored and the ps1 is blocked. The -Command +
rem  Invoke-Expression form below works under ANY execution policy
rem  (Restricted / RemoteSigned / AllSigned), because policy only
rem  governs script files, not command-line code.
rem
rem  The script itself is idempotent: if WinRM is already enabled
rem  it exits without changes, so repeated runs are safe.
rem ============================================================

powershell.exe -NoLogo -NoProfile -Command "$c = Get-Content -LiteralPath '\\smrw.local\NETLOGON\enable-winrm.ps1' -Raw; Invoke-Expression $c"
exit /b %errorlevel%
