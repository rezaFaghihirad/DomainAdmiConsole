@echo off
rem ============================================================
rem  KSC wrapper: captures the interactive user's desktop.
rem  PREREQUISITE: put get-user-screenshot.ps1 in NETLOGON as
rem  \\smrw.local\NETLOGON\get-user-screenshot.ps1
rem
rem  The PNG is saved on the CLIENT in
rem     C:\ProgramData\WinRM-Temp\screenshots
rem  Retrieve it with the KSC "Get files from devices" task or
rem  the admin share (\\pc\c$\ProgramData\WinRM-Temp\screenshots).
rem  The script runs as SYSTEM (session 0) and internally creates
rem  a Scheduled Task in the logged-on user's session, so the
rem  desktop is captured correctly.
rem ============================================================

powershell.exe -NoLogo -NoProfile -Command "$c = Get-Content -LiteralPath '\\smrw.local\NETLOGON\get-user-screenshot.ps1' -Raw; Invoke-Expression $c"
exit /b %errorlevel%
