param(
    [string]$GuestDir = (Join-Path $HOME '.vmcontrol-guest'),
    [string]$StagingDir = (Join-Path $HOME '.vmcontrol-stage'),
    [switch]$Yes
)
$ErrorActionPreference = 'Stop'

$current = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($current.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run as the dedicated non-elevated guest user, not Administrator.'
}

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$venvDir = Join-Path $repoRoot '.venv'

function Assert-SafeTarget([string]$PathValue) {
    if ([string]::IsNullOrWhiteSpace($PathValue) -or -not [System.IO.Path]::IsPathRooted($PathValue)) {
        throw "Require an absolute path: $PathValue"
    }
    $normalized = $PathValue.TrimEnd('\', '/')
    $homeNorm = $HOME.TrimEnd('\', '/')
    $rootNorm = ([System.IO.Path]::GetPathRoot($PathValue)).TrimEnd('\', '/')
    if ($normalized -ieq $homeNorm -or $normalized -ieq $rootNorm) {
        throw "Refusing unsafe removal path: $PathValue"
    }
    if (Test-Path -LiteralPath $PathValue) {
        $item = Get-Item -LiteralPath $PathValue -Force
        if ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) {
            throw "Refusing to follow reparse point or symlink: $PathValue"
        }
    }
}

Write-Output 'Stop any running guest_drivers helper terminal with Ctrl+C before removing files.'
foreach ($target in @($venvDir, $GuestDir, $StagingDir)) {
    Assert-SafeTarget $target
    if (Test-Path -LiteralPath $target) {
        if ($Yes) {
            Remove-Item -LiteralPath $target -Recurse -Force
            Write-Output "Removed $target"
        } else {
            Write-Output "[dry-run] Would remove $target"
        }
    } else {
        Write-Output "Not present: $target"
    }
}

if (-not $Yes) {
    Write-Output 'Dry-run complete. Re-run with -Yes to delete the listed paths.'
}

Write-Output ''
Write-Output 'Remaining manual cleanup and host credential revocation:'
Write-Output '1. On the host: run `vmcontrol pause <vm_id>` or `vmcontrol stop`.'
Write-Output '2. On the host: remove this target helper entry and grants from $HOME\.vmcontrol\policy.json,'
Write-Output '   delete $HOME\.vmcontrol\pair-<name>\, and restart any running MCP processes.'
Write-Output '3. Inside the guest: remove any helper firewall rule (e.g. Remove-NetFirewallRule) and'
Write-Output '   delete the guest-only checkout directory when no longer needed.'
