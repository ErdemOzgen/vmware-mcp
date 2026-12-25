param([Parameter(Mandatory=$true)][Guid]$GuestUuid)
$ErrorActionPreference = 'Stop'
$vm = Get-CimInstance -ClassName Win32_ComputerSystemProduct
$vendor = ($vm.Vendor -as [string]).Trim().ToLowerInvariant()
$validVendor = $vendor -in @('vmware, inc.', 'vmware, inc', 'vmware')
$current = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
$sessionId = (Get-Process -Id $PID).SessionId
Add-Type -Namespace VMControlInstall -Name Native -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll")]
public static extern uint WTSGetActiveConsoleSessionId();
[System.Runtime.InteropServices.DllImport("user32.dll")]
public static extern int GetSystemMetrics(int nIndex);
'@
$isRemote = [VMControlInstall.Native]::GetSystemMetrics(0x1000) -ne 0
$consoleSession = [VMControlInstall.Native]::WTSGetActiveConsoleSessionId()
if (-not $validVendor -or [Guid]$vm.UUID -ne $GuestUuid -or $GuestUuid -eq [Guid]::Empty -or
    $sessionId -eq 0 -or $isRemote -or $consoleSession -ne [uint32]$sessionId -or
    $current.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Only the verified non-elevated active local console session in this VMware guest may install this helper.'
}
Get-Command uv -ErrorAction Stop | Out-Null
Push-Location (Join-Path $PSScriptRoot '..')
try {
    uv sync --frozen --no-dev --extra guest --python 3.12
    if ($LASTEXITCODE -ne 0) { throw 'Guest dependency installation failed' }
    & .\.venv\Scripts\python.exe -c 'import comtypes, win32api'
    if ($LASTEXITCODE -ne 0) { throw 'Guest Windows dependency verification failed' }
    Write-Output 'Guest dependencies ready. See docs/enrollment.md to start the helper explicitly.'
} finally { Pop-Location }
