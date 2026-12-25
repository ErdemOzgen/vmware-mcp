@echo off
setlocal
set "PS=%SYSTEMROOT%\System32\WindowsPowerShell\v1.0\powershell.exe"
set "NETCMD=%~dp0Network.cmd"
echo Windows disposable guest setup. Requires one UAC approval inside this VM.
echo Configures only the host-only NIC (__GUEST_IP__) and TCP __PORT__ firewall rule from __HOST_IP__.
echo Run Teardown.cmd to remove the firewall rule and static IP after testing.
"%PS%" -NoProfile -Command "$ErrorActionPreference='Stop'; $p=Get-CimInstance Win32_ComputerSystemProduct; $v=($p.Vendor -as [string]).Trim().ToLowerInvariant(); if($v -notin @('vmware, inc.','vmware, inc','vmware') -or [Guid]$p.UUID -ne [Guid]'__UUID__'){throw 'Only the disposable Windows VM is allowed'}; if(([Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)){throw 'Launch Setup.cmd as a normal user.'}; $p=Start-Process -FilePath $env:NETCMD -Verb RunAs -Wait -PassThru; exit $p.ExitCode"
if errorlevel 1 goto failed
"%~dp0runtime\python.exe" "%~dp0runtime\guest_start.py"
if errorlevel 1 goto failed
exit /b 0
:failed
echo Setup stopped. Check the message above. No automatic retry.
pause
exit /b 1
