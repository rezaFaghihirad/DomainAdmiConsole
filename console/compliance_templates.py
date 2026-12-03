"""قالب‌های سیاست (Policy). هر قالب = بررسی + (اختیاری) اصلاح.

قرارداد اسکریپت: بلوک check باید متغیرهای $ok (bool) و $detail (متن) را بسازد.
بلوک fix (اگر باشد) قبل از check اجرا می‌شود تا نتیجه‌ی نهایی «بعد از اصلاح» سنجیده شود.
جایگاه پارامتر: %%KEY%% (مثل تسک‌ها).
"""
from .tasks_data import P

# تشخیص آنتی‌ویروس فعال (همان منطق وضعیت‌سنجی: موتور واقعی Kaspersky، بعد محصول فعال غیر-Defender)
AV_DETECT = r"""
$avl=@(Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | ForEach-Object { [pscustomobject]@{ N=$_.displayName; On=(($_.productState -band 0x1000) -ne 0) } })
$av=$null; $avOn=$false
$k=Get-Service | Where-Object { $_.Status -eq 'Running' -and ($_.Name -match '^(AVP|KAVFS)' -or ($_.DisplayName -match 'Kaspersky' -and $_.Name -notmatch '^klnagent')) } | Select-Object -First 1
if($k){ $av=$k.DisplayName; $avOn=$true }
else {
  $e=@($avl | Where-Object { $_.On -and $_.N -notmatch 'Defender' })[0]
  if(-not $e){ $e=@($avl | Where-Object { $_.On })[0] }
  if($e){ $av=$e.N; $avOn=$true }
  else { $kn=Get-Service | Where-Object { $_.DisplayName -match 'Kaspersky' } | Select-Object -First 1; if($kn){ $av=$kn.DisplayName } elseif($avl.Count){ $av=$avl[0].N } }
}
$ok=$avOn; $detail=$(if($av){"$av" + $(if($avOn){' (فعال)'}else{' (غیرفعال)'})}else{'آنتی‌ویروسی یافت نشد'})
"""

TS = r"'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'"

TEMPLATES = [
    dict(id="usb_blocked", name="ذخیره‌ساز USB مسدود باشد", cat="دستگاه‌ها",
         desc="درایور USBSTOR غیرفعال (Start=4) باشد؛ فلش‌ها شناسایی نشوند.",
         check=r"""
$s=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR').Start
$ok=($s -eq 4); $detail="USBSTOR Start=$s (مسدود=4، مجاز=3)"
""",
         fix=r"""
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\USBSTOR' -Name Start -Value 4 -Type DWord
""", params=[]),
    dict(id="usb_readonly", name="فلش فقط‌خواندنی باشد", cat="دستگاه‌ها",
         desc="نوشتن روی USB ممنوع (WriteProtect=1)؛ خواندن آزاد است.",
         check=r"""
$w=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies').WriteProtect
$ok=($w -eq 1); $detail="WriteProtect=$w"
""",
         fix=r"""
$k='HKLM:\SYSTEM\CurrentControlSet\Control\StorageDevicePolicies'
if(-not (Test-Path $k)){ New-Item -Path $k -Force | Out-Null }
Set-ItemProperty -Path $k -Name WriteProtect -Value 1 -Type DWord
""", params=[]),
    dict(id="rdp_off", name="Remote Desktop خاموش باشد", cat="دسترسی از راه دور",
         desc="RDP غیرفعال و قانون فایروال آن بسته باشد.",
         check=r"""
$d=(Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server').fDenyTSConnections
$ok=($d -eq 1); $detail=$(if($ok){'RDP غیرفعال است'}else{'RDP فعال است'})
""",
         fix=r"""
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -Name fDenyTSConnections -Value 1 -Type DWord
Disable-NetFirewallRule -Group '@FirewallAPI.dll,-28752' -ErrorAction SilentlyContinue
""", params=[]),
    dict(id="rdp_nla", name="اگر RDP روشن است، NLA الزامی باشد", cat="دسترسی از راه دور",
         desc="احراز هویت سطح شبکه (NLA) برای RDP اجباری باشد.",
         check=r"""
$t='HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server'
$d=(Get-ItemProperty $t).fDenyTSConnections; $n=(Get-ItemProperty "$t\WinStations\RDP-Tcp").UserAuthentication
$ok=(($d -eq 1) -or ($n -eq 1)); $detail="RDP-خاموش=$($d -eq 1) NLA=$n"
""",
         fix=r"""
Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1 -Type DWord
""", params=[]),
    dict(id="uvnc_running", name="سرویس UltraVNC در حال اجرا و Automatic باشد", cat="دسترسی از راه دور",
         desc="سرویس winvnc باید Running و StartMode=Auto باشد تا بعد از ری‌استارت بالا بیاید. اصلاح: Automatic + Start.",
         check=r"""
$s=Get-CimInstance Win32_Service | Where-Object { $_.PathName -match 'winvnc' } | Select-Object -First 1
$ok=[bool]($s -and $s.State -eq 'Running' -and $s.StartMode -eq 'Auto')
$detail=$(if($s){"$($s.Name): $($s.State) / $($s.StartMode)"}else{'UltraVNC نصب نیست'})
""",
         fix=r"""
$s=Get-CimInstance Win32_Service | Where-Object { $_.PathName -match 'winvnc' } | Select-Object -First 1
if($s){ Set-Service -Name $s.Name -StartupType Automatic; Start-Service -Name $s.Name }
""", params=[]),
    dict(id="firewall_on", name="فایروال ویندوز روشن باشد", cat="امنیت پایه",
         desc="هر سه پروفایل (Domain/Private/Public) فعال باشند.",
         check=r"""
$off=@(Get-NetFirewallProfile | Where-Object { -not $_.Enabled })
$ok=($off.Count -eq 0); $detail=$(if($ok){'همه‌ی پروفایل‌ها فعال'}else{'غیرفعال: ' + ($off.Name -join ', ')})
""",
         fix=r"""
Set-NetFirewallProfile -All -Enabled True
""", params=[]),
    dict(id="smb1_off", name="SMBv1 خاموش باشد", cat="امنیت پایه",
         desc="پروتکل قدیمی و آسیب‌پذیر SMBv1 غیرفعال باشد.",
         check=r"""
$v=(Get-SmbServerConfiguration).EnableSMB1Protocol
$ok=(-not $v); $detail="EnableSMB1Protocol=$v"
""",
         fix=r"""
Set-SmbServerConfiguration -EnableSMB1Protocol $false -Force -Confirm:$false
""", params=[]),
    dict(id="uac_on", name="UAC روشن باشد", cat="امنیت پایه",
         desc="کنترل حساب کاربری فعال باشد (اصلاح نیاز به ری‌استارت دارد).",
         check=r"""
$u=(Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System').EnableLUA
$ok=($u -eq 1); $detail="EnableLUA=$u"
""",
         fix=r"""
Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -Value 1 -Type DWord
""", params=[], reboot=True),
    dict(id="guest_off", name="حساب Guest غیرفعال باشد", cat="حساب‌ها",
         desc="حساب مهمان محلی (RID 501) غیرفعال باشد.",
         check=r"""
$g=Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' }
$ok=(-not ($g -and $g.Enabled)); $detail="Guest enabled=$($g.Enabled)"
""",
         fix=r"""
Get-LocalUser | Where-Object { $_.SID.Value -like '*-501' } | Disable-LocalUser
""", params=[]),
    dict(id="autologon_off", name="ورود خودکار (AutoAdminLogon) خاموش باشد", cat="حساب‌ها",
         desc="رمز کاربر نباید به‌صورت متن ساده در رجیستری برای ورود خودکار نگه داشته شود.",
         check=r"""
$w=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$ok=($w.AutoAdminLogon -ne '1'); $detail="AutoAdminLogon=$($w.AutoAdminLogon)"
""",
         fix=r"""
$k='HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
Set-ItemProperty -Path $k -Name AutoAdminLogon -Value '0'
Remove-ItemProperty -Path $k -Name DefaultPassword -ErrorAction SilentlyContinue
""", params=[]),
    dict(id="admins_max", name="تعداد ادمین‌های محلی از حدی بیشتر نباشد", cat="حساب‌ها",
         desc="اعضای گروه Administrators محلی (فقط بررسی؛ اصلاح دستی).",
         check=r"""
$a=@(Get-LocalGroupMember -SID 'S-1-5-32-544')
$ok=($a.Count -le %%MAX%%); $detail="$($a.Count) عضو: " + ($a.Name -join ', ')
""", fix="", params=[P("MAX", "حداکثر تعداد مجاز", "3", pattern=r"\d{1,2}", required=True)]),
    dict(id="av_active", name="آنتی‌ویروس فعال باشد", cat="امنیت پایه",
         desc="کاسپرسکی (یا هر آنتی‌ویروس فعال) در حال اجرا باشد؛ Defender در حالت passive حساب نمی‌شود (فقط بررسی).",
         check=AV_DETECT, fix="", params=[]),
    dict(id="bitlocker_c", name="BitLocker روی C: روشن باشد", cat="امنیت پایه",
         desc="رمزنگاری درایو سیستم (فقط بررسی).",
         check=r"""
$b=Get-BitLockerVolume -MountPoint 'C:'
$ok=($b -and $b.ProtectionStatus -eq 'On'); $detail="ProtectionStatus=$($b.ProtectionStatus)"
""", fix="", params=[]),
    dict(id="time_service", name="سرویس زمان (W32Time) در حال اجرا باشد", cat="سلامت سیستم",
         desc="برای Kerberos و دامین ضروری است.",
         check=r"""
$s=Get-Service W32Time
$ok=($s.Status -eq 'Running'); $detail="W32Time=$($s.Status)"
""",
         fix=r"""
Set-Service W32Time -StartupType Automatic
Start-Service W32Time
""", params=[]),
    dict(id="disk_free", name="فضای آزاد C: کمتر از حد نشود", cat="سلامت سیستم",
         desc="درصد فضای آزاد درایو C (فقط بررسی).",
         check=r"""
$c=Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='C:'"
$p=[int](100*$c.FreeSpace/$c.Size)
$ok=($p -ge %%MIN_PCT%%); $detail="فضای آزاد C: $p% (حداقل %%MIN_PCT%%%)"
""", fix="", params=[P("MIN_PCT", "حداقل درصد فضای آزاد", "15", pattern=r"\d{1,2}", required=True)]),
    dict(id="uptime_max", name="سیستم بیش از N روز ری‌استارت‌نشده نباشد", cat="سلامت سیستم",
         desc="آپ‌تایم طولانی یعنی آپدیت‌ها اعمال نشده‌اند (فقط بررسی).",
         check=r"""
$os=Get-CimInstance Win32_OperatingSystem
$d=[int](((Get-Date)-$os.LastBootUpTime).TotalDays)
$ok=($d -le %%MAX_DAYS%%); $detail="$d روز از آخرین بوت (حداکثر %%MAX_DAYS%%)"
""", fix="", params=[P("MAX_DAYS", "حداکثر روز", "30", pattern=r"\d{1,3}", required=True)]),
    dict(id="no_pending_reboot", name="ری‌استارت معلق نداشته باشد", cat="سلامت سیستم",
         desc="نصب‌ها/آپدیت‌های منتظر ری‌استارت (فقط بررسی).",
         check=r"""
$p=@()
if(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending'){$p+='CBS'}
if(Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'){$p+='WU'}
$ok=($p.Count -eq 0); $detail=$(if($ok){'ری‌استارت معلق نیست'}else{'منتظر ری‌استارت: ' + ($p -join ',')})
""", fix="", params=[]),
]

BY_ID = {t["id"]: t for t in TEMPLATES}
for _t in TEMPLATES:
    _t.setdefault("reboot", False)
    _t["fixable"] = bool(_t["fix"].strip())
