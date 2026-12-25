@echo off
setlocal
set "PS=%SYSTEMROOT%\System32\WindowsPowerShell\v1.0\powershell.exe"
echo Removing VMControl disposable lab firewall rule and static IP (__GUEST_IP__).
"%PS%" -NoProfile -Command "$ErrorActionPreference='Stop'; $p=Get-CimInstance Win32_ComputerSystemProduct; $v=($p.Vendor -as [string]).Trim().ToLowerInvariant(); if($v -notin @('vmware, inc.','vmware, inc','vmware') -or [Guid]$p.UUID -ne [Guid]'__UUID__'){throw 'Wrong guest'}; $rule=Get-NetFirewallRule -Name 'VMControl-Lab-Win' -ErrorAction SilentlyContinue; if($rule){Remove-NetFirewallRule -Name 'VMControl-Lab-Win'}; $ips=@(Get-NetIPAddress -IPAddress '__GUEST_IP__' -AddressFamily IPv4 -ErrorAction SilentlyContinue); foreach($ip in $ips){Remove-NetIPAddress -InterfaceIndex $ip.InterfaceIndex -IPAddress '__GUEST_IP__' -Confirm:$false}; Write-Output 'Lab firewall rule and static IP removed.'; exit 0"
if errorlevel 1 (
  pause
  exit /b 1
)
exit /b 0
