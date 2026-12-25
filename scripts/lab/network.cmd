@echo off
setlocal
"%SYSTEMROOT%\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -Command "$ErrorActionPreference='Stop'; $p=Get-CimInstance Win32_ComputerSystemProduct; $v=($p.Vendor -as [string]).Trim().ToLowerInvariant(); if($v -notin @('vmware, inc.','vmware, inc','vmware') -or [Guid]$p.UUID -ne [Guid]'__UUID__'){throw 'Wrong guest'}; $nic=@(Get-NetAdapter -Physical | Where-Object Status -eq 'Up');if($nic.Count -ne 1){throw 'Expected one active Ethernet adapter'}; $i=$nic[0].ifIndex; $ips=@(Get-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -ErrorAction SilentlyContinue); if($ips.IPAddress -notcontains '__GUEST_IP__'){New-NetIPAddress -InterfaceIndex $i -AddressFamily IPv4 -IPAddress '__GUEST_IP__' -PrefixLength 24 | Out-Null; Start-Sleep 3}; if(Get-NetRoute -InterfaceIndex $i -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue){throw 'Unexpected default gateway'}; if(!(Get-NetFirewallRule -Name 'VMControl-Lab-Win' -ErrorAction SilentlyContinue)){New-NetFirewallRule -Name 'VMControl-Lab-Win' -DisplayName 'VMControl disposable helper' -Direction Inbound -Action Allow -Protocol TCP -LocalPort __PORT__ -LocalAddress '__GUEST_IP__' -RemoteAddress '__HOST_IP__' -Profile Any | Out-Null}; exit 0"
if errorlevel 1 (
  pause
  exit /b 1
)
exit /b 0
