<#
.SYNOPSIS
Read-only host evidence for CVE-2026-85880 version research.

This is NOT a kernel PoC, and a below-baseline OS build is NOT a
demonstration that an ALPC exploit worked.
#>
[CmdletBinding()]
param([string]$OutputPath = "evidence/windows-kernel-evidence.json")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if ($env:OS -ne "Windows_NT") {
    throw "This collector runs on Windows only."
}
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop
$parts = [string]$os.Version -split "\."
if ($parts.Count -lt 3) { throw "Could not resolve CIM OS version." }

$ubr = $null
try {
    $key = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion" -ErrorAction Stop
    if ($null -ne $key.PSObject.Properties["UBR"]) {
        $ubr = [int]$key.UBR
    }
} catch {
    Write-Warning "Windows UBR could not be collected. Patch baseline assessment will be inconclusive."
}
$hotfixes = @()
try {
    $hotfixes = @(Get-HotFix -ErrorAction Stop |
        Sort-Object InstalledOn -Descending |
        Select-Object -First 12 -Property HotFixID, InstalledOn)
} catch {
    Write-Warning "Get-HotFix is not available on this host."
}
$privileges = @()
try {
    # Raw localized output for analyst review; never infer token elevation
    # solely from the name of a privilege being listed.
    $privileges = @(& whoami.exe /priv 2>$null)
} catch {
    Write-Warning "whoami.exe /priv unavailable."
}
$evidence = [ordered]@{
    schema = "attack-chain2-windows-host-evidence-v1"
    cve_context = "CVE-2026-85880"
    collected_at_utc = ([DateTime]::UtcNow.ToString("o"))
    os_name = [string]$os.Caption
    os_version = [ordered]@{
        major = [int]$parts[0]
        minor = [int]$parts[1]
        build = [int]$parts[2]
        ubr = $ubr
    }
    installed_hotfixes = @($hotfixes)
    current_token_privilege_listing = @($privileges)
    alpc_exploit_executed = $false
    kernel_privilege_escalation_observed = $false
}
$target = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$folder = Split-Path -Parent $target
if (-not (Test-Path -LiteralPath $folder)) {
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
}
$evidence | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $target -Encoding UTF8
Write-Host "Saved read-only Windows evidence: $target"
Write-Warning "Sanitize host name, OS details, hotfix list, and privileges before publishing."
