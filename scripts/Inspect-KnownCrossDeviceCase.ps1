<#
.SYNOPSIS
  TrustRift historical case evidence: CVE-2026-66804 (read-only).
.DESCRIPTION
  Checks ONLY a documented Windows Cross Device Service COM registration.
  Reads local registry and Windows release metadata; it never creates any file,
  modifies a COM registry key, activates a COM class, or uses custom marshaling.
  Registry status alone is not proof of exploitability.
#>
[CmdletBinding()]
param([string]$OutputPath = '.\evidence\crossdevice-cve-2026-66804.json')
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows only' }

$clsid = '{E9F83CF2-E0C0-4CA7-AF01-E90C70BEF496}'
$view = if ([Environment]::Is64BitOperatingSystem) {
    [Microsoft.Win32.RegistryView]::Registry64
} else {
    [Microsoft.Win32.RegistryView]::Registry32
}
$base = [Microsoft.Win32.RegistryKey]::OpenBaseKey(
    [Microsoft.Win32.RegistryHive]::LocalMachine, $view)
$registration = $null
$server = $null
try {
    $registration = $base.OpenSubKey(
        ('SOFTWARE\Classes\CLSID\' + $clsid), $false)
    if ($null -ne $registration) {
        $server = $registration.OpenSubKey('InprocServer32', $false)
    }
    $registrationPresent = $null -ne $registration
    $inprocPresent = $null -ne $server
    $rawPath = $null
    if ($inprocPresent) {
        $value = $server.GetValue('', $null,
            [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($value -is [string] -and $value.Trim()) {
            $rawPath = [string]$value
        }
    }
} finally {
    if ($null -ne $server) { $server.Dispose() }
    if ($null -ne $registration) { $registration.Dispose() }
    $base.Dispose()
}

$pathKnown = -not [string]::IsNullOrWhiteSpace($rawPath)
$missing = $null
$underProgramData = $null
if ($pathKnown) {
    $expanded = [Environment]::ExpandEnvironmentVariables($rawPath)
    # Static existence only; never load a DLL from a suspect path.
    $missing = -not [IO.File]::Exists($expanded)
    $common = [Environment]::GetFolderPath(
        [Environment+SpecialFolder]::CommonApplicationData)
    if ($common) {
        $prefix = [IO.Path]::GetFullPath($common).TrimEnd('\') + '\'
        try {
            $absolute = [IO.Path]::GetFullPath($expanded)
            $underProgramData = $absolute.StartsWith(
                $prefix, [StringComparison]::OrdinalIgnoreCase)
        } catch {
            $underProgramData = $null
        }
    }
}
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$parts = [string]$os.Version -split '\.'
if ($parts.Count -lt 3) { throw 'Cannot obtain Windows release version' }
$buildRevision = $null
try {
    $key = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    if ($null -ne $key.PSObject.Properties['UBR']) {
        $buildRevision = [int]$key.UBR
    }
} catch {
    Write-Warning 'Windows Update Build Revision (UBR) could not be collected.'
}

$evidence = [ordered]@{
    schema = 'trustrift.known_com_case.v1'
    cve = 'CVE-2026-66804'
    collected_at_utc = [DateTime]::UtcNow.ToString('o')
    os = [ordered]@{
        major = [int]$parts[0]
        minor = [int]$parts[1]
        build = [int]$parts[2]
        ubr = $buildRevision
    }
    registration = [ordered]@{
        native_registry_view = if ([Environment]::Is64BitOperatingSystem) { '64' } else { '32' }
        clsid = $clsid
        clsid_registered = [bool]$registrationPresent
        inproc_server_registered = [bool]$inprocPresent
        server_path_specified = [bool]$pathKnown
        registered_dll_missing = $missing
        registered_path_under_programdata = $underProgramData
    }
    actions = @('read_machine_registry','read_os_version','test_registered_file_existence')
    com_activated = $false
    dll_loaded = $false
    exploit_executed = $false
    privilege_escalation_observed = $false
}
$destination = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
    $OutputPath)
$folder = Split-Path -Parent $destination
if (-not (Test-Path -LiteralPath $folder -PathType Container)) {
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
}
$evidence | ConvertTo-Json -Depth 6 |
    Set-Content -LiteralPath $destination -Encoding UTF8
Write-Host "Read-only historical case evidence saved: $destination"
Write-Host 'No COM objects activated, no files created at the registered DLL path.'
