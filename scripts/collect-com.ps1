<#
.SYNOPSIS
  TrustRift: read-only inventory of COM AppID -> CLSID -> Windows service links.
.DESCRIPTION
  Uses registry metadata and Win32_Service. Does not activate COM objects,
  call RPC methods, change tokens, create services, or alter registry values.
  Run in a normal Windows PowerShell console. Review JSON before sharing.
#>
[CmdletBinding()]
param(
    [string]$OutputPath = ".\evidence\com-inventory.json",
    [ValidateRange(1, 25000)][int]$MaxAppIds = 5000,
    [ValidateRange(1, 25000)][int]$MaxClasses = 20000
)
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
if ($env:OS -ne 'Windows_NT') { throw 'TrustRift collector requires Windows' }
$appidRoot = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\AppID'
$clsidRoot = 'Registry::HKEY_LOCAL_MACHINE\SOFTWARE\Classes\CLSID'
$tracked = @{}
$appids = New-Object 'System.Collections.Generic.List[object]'
$classes = New-Object 'System.Collections.Generic.List[object]'
$truncated = $false
$warnings = New-Object 'System.Collections.Generic.List[string]'

foreach ($key in (Get-ChildItem -LiteralPath $appidRoot -ErrorAction Stop)) {
    if ($appids.Count -ge $MaxAppIds) { $truncated = $true; break }
    $id = [string]$key.PSChildName
    if ($id -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { continue }
    $p = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue
    if ($null -eq $p) { continue }
    $runAs = ''
    $localSvc = ''
    $launch = $false
    $access = $false
    if ($null -ne $p.PSObject.Properties['RunAs']) {
        $runAs = [string]$p.PSObject.Properties['RunAs'].Value
    }
    if ($null -ne $p.PSObject.Properties['LocalService']) {
        $localSvc = [string]$p.PSObject.Properties['LocalService'].Value
    }
    $launch = $null -ne $p.PSObject.Properties['LaunchPermission']
    $access = $null -ne $p.PSObject.Properties['AccessPermission']
    if (-not $localSvc -and -not $runAs -and -not $launch -and -not $access) {
        continue
    }
    $appids.Add([ordered]@{
        appid = $id
        local_service = $localSvc
        run_as = $runAs
        launch_permission_configured = [bool]$launch
        access_permission_configured = [bool]$access
    })
    $tracked[$id.ToUpperInvariant()] = $true
}

foreach ($key in (Get-ChildItem -LiteralPath $clsidRoot -ErrorAction Stop)) {
    if ($classes.Count -ge $MaxClasses) { $truncated = $true; break }
    $clsid = [string]$key.PSChildName
    if ($clsid -notmatch '^\{[0-9A-Fa-f-]{36}\}$') { continue }
    $p = Get-ItemProperty -LiteralPath $key.PSPath -ErrorAction SilentlyContinue
    if ($null -eq $p) { continue }
    $appid = ''
    if ($null -ne $p.PSObject.Properties['AppID']) {
        $appid = [string]$p.PSObject.Properties['AppID'].Value
    }
    if (-not $appid -or -not $tracked.ContainsKey($appid.ToUpperInvariant())) { continue }
    $classes.Add([ordered]@{ clsid = $clsid; appid = $appid })
}

$linkedServices = @{}
foreach ($app in $appids) {
    $name = [string]$app.local_service
    if ($name) { $linkedServices[$name.ToLowerInvariant()] = $true }
}
$services = New-Object 'System.Collections.Generic.List[object]'
if ($linkedServices.Count -gt 0) {
    try {
        foreach ($service in @(Get-CimInstance -ClassName Win32_Service -ErrorAction Stop)) {
            $serviceName = [string]$service.Name
            if (-not $linkedServices.ContainsKey($serviceName.ToLowerInvariant())) {
                continue
            }
            $services.Add([ordered]@{
                name = $serviceName
                account = [string]$service.StartName
                state = [string]$service.State
            })
        }
    } catch {
        $warnings.Add("Service metadata could not be collected; links may be unresolved.")
    }
}

$principal = [System.Security.Principal.WindowsPrincipal]::new(
    [System.Security.Principal.WindowsIdentity]::GetCurrent()
)
$os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
$result = [ordered]@{
    schema = "trustrift.inventory.v1"
    collected_at_utc = [DateTime]::UtcNow.ToString('o')
    host = [ordered]@{
        os_version = [string]$os.Version
        source = "local_windows_registry_and_cim"
    }
    subject = [ordered]@{
        token_admin_enabled = $principal.IsInRole(
            [System.Security.Principal.WindowsBuiltInRole]::Administrator)
    }
    truncated = $truncated
    warnings = @($warnings.ToArray())
    appids = @($appids.ToArray())
    classes = @($classes.ToArray())
    services = @($services.ToArray())
}
$full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath(
    $OutputPath
)
$folder = Split-Path -Parent $full
if (-not (Test-Path -LiteralPath $folder)) {
    New-Item -ItemType Directory -Path $folder -Force | Out-Null
}
$result | ConvertTo-Json -Depth 7 |
    Set-Content -LiteralPath $full -Encoding UTF8
Write-Host "Saved $($appids.Count) AppIDs / $($classes.Count) CLSIDs / $($services.Count) services"
Write-Host "Inventory file: $full"
Write-Warning "Static COM registration does not prove an activation right or a vulnerability. Keep host inventory private."
