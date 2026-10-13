<#
.SYNOPSIS
    Build, run and independently verify Windows security-boundary observations.

.DESCRIPTION
    No elevation, external host, script download or protected-system modification.
    Verifies *actual* CreateProcess and ACL behavior from the native executable.
    Does not establish CVE exploitability.
#>
[CmdletBinding()]
param(
    [switch]$NoBuild
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$exe = Join-Path $root 'build\Release\attack_chain2.exe'
if (-not $NoBuild) {
    & cmake -S $root -B (Join-Path $root 'build') -A x64
    if ($LASTEXITCODE -ne 0) { throw "CMake configuration failed" }
    & cmake --build (Join-Path $root 'build') --config Release
    if ($LASTEXITCODE -ne 0) { throw "C++ compilation failed" }
}
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) {
    throw "Missing compiled executable: $exe"
}

$lines = @(& $exe)
$nativeExit = $LASTEXITCODE
$records = New-Object 'System.Collections.Generic.List[object]'
foreach ($line in $lines) {
    if ([string]::IsNullOrWhiteSpace([string]$line)) { continue }
    try { $row = ConvertFrom-Json -InputObject ([string]$line) -ErrorAction Stop }
    catch { throw "Non-JSON native output: $line" }
    if ($null -ne $row.PSObject.Properties['stage']) {
        $records.Add($row)
    }
}
if ($nativeExit -ne 0) { throw "Native Windows PoC failed (exit $nativeExit)" }
if ($records.Count -ne 4) {
    throw "Expected 4 genuine Win32 evidence events; received $($records.Count)"
}

for ($i=0; $i -lt 4; $i++) {
    $actual = $records[$i]
    if ([int]$actual.stage -ne ($i + 1) -or $actual.pass -ne $true) {
        throw "Boundary verification failed at stage $($i + 1): $($actual | ConvertTo-Json -Compress)"
    }
}
if ([int]$records[1].win32_error -ne 5) {
    throw "Stage 2 must demonstrate genuine Win32 ERROR_ACCESS_DENIED (5)"
}
if ($records[2].name -ne 'authorized-acl-restoration') {
    throw "Stage 3 is NOT a privilege escalation; wrong stage classification"
}
$artifact = [string]$records[3].artifact
if (-not $artifact -or -not (Test-Path -LiteralPath $artifact -PathType Leaf)) {
    throw "Stage 4 proof file is missing on disk"
}
$contents = [System.IO.File]::ReadAllText($artifact)
if (-not $contents.Contains('ATTACK-CHAIN2-PROOF')) {
    throw "Stage 4 claimed success without a real proof marker on disk"
}

Write-Host "Verified four native Windows API stages with independent disk read-back." -ForegroundColor Green
Write-Host "Proof: $artifact"
Write-Host "Important: No CVE exploited; no elevation or sandbox escape occurred."
$records | ConvertTo-Json -Depth 5
