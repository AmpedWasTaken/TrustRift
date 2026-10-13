<#
.SYNOPSIS
  Capture one REAL Win32 boundary observation and executable SHA256.
.DESCRIPTION
  No environment modifications. Run from the appropriate Windows VM and
  token context. This does not execute any exploit.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [ValidateSet('baseline','candidate','patched')]
    [string]$Phase,

    [Parameter(Mandatory=$true)]
    [string]$OutputPath,

    [string]$Binary = '.\windows\build\Release\boundary_probe.exe'
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$exe = (Resolve-Path -LiteralPath $Binary -ErrorAction Stop).Path
$hash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
$lines = @(& $exe --phase $Phase)
if ($LASTEXITCODE -ne 0) {
    throw "Win32 boundary probe failed (exit $LASTEXITCODE): $($lines -join '; ')"
}
if ($lines.Count -ne 1) {
    throw 'Expected exactly one machine-readable observation from native probe'
}
try { $probe = ConvertFrom-Json -InputObject ([string]$lines[0]) -ErrorAction Stop }
catch { throw 'Probe returned invalid JSON' }
if ($probe.schema -ne 'trustrift.boundary.v1' -or $probe.phase -ne $Phase) {
    throw 'Unexpected probe schema or phase'
}
$record = [ordered]@{
    schema = 'trustrift.boundary.evidence.v1'
    collected_at_utc = [DateTime]::UtcNow.ToString('o')
    executable_sha256 = $hash
    probe = $probe
    exploit_execution_verified = $false
    interpretation = 'Real Win32 access measurement; not proof of vulnerability'
}
$full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($OutputPath)
$folder = Split-Path -Parent $full
if (-not (Test-Path -LiteralPath $folder)) {
    New-Item -ItemType Directory -Force -Path $folder | Out-Null
}
$record | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $full -Encoding UTF8
Write-Host "Real Win32 observation saved to $full"
Write-Host "Access outcome: $($probe.access.result)"
Write-Warning 'A token change or successful access does not automatically establish a CVE or an exploit.'
