$ErrorActionPreference = 'Stop'
Push-Location (Join-Path $PSScriptRoot '..')
try {
    Get-Command uv -ErrorAction Stop | Out-Null
    uv sync --frozen --extra vsphere --python 3.12
    if ($LASTEXITCODE -ne 0) { throw 'Dependency installation failed' }
    $program = (Resolve-Path '.\.venv\Scripts\vmcontrol.exe').Path
    & $program doctor
    if ($LASTEXITCODE -ne 0) { throw 'Doctor failed' }
    Write-Output "Installed host executable at $program"
} finally { Pop-Location }
