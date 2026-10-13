<#
.SYNOPSIS
  Initialize one protected, harmless TrustRift test fixture.
.DESCRIPTION
  One-time setup in a disposable, authorized Windows VM.
  Must run as Administrator. Affects ONLY a previously nonexistent
  %ProgramData%\TrustRift folder and marker file.
  No Windows vulnerability is triggered.
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Windows only' }
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
$p = [Security.Principal.WindowsPrincipal]::new($id)
if (-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Run from an elevated Administrator console in your isolated VM.'
}
$common = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
if (-not $common) { throw 'Unable to locate Windows ProgramData folder' }
$root = Join-Path $common 'TrustRift'
$file = Join-Path $root 'boundary-marker.txt'
if (Test-Path -LiteralPath $root) {
    throw "Refusing to change an existing path. Create only in a clean VM: $root"
}
if (-not $PSCmdlet.ShouldProcess($root, 'Create new protected research fixture')) {
    return
}
[void][IO.Directory]::CreateDirectory($root)
try {
    $dacl = [Security.AccessControl.DirectorySecurity]::new()
    $dacl.SetAccessRuleProtection($true, $false)
    $inherit = [Security.AccessControl.InheritanceFlags](
        [int][Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
        [int][Security.AccessControl.InheritanceFlags]::ObjectInherit)
    foreach ($sidText in @('S-1-5-18','S-1-5-32-544')) {
        $sid = [Security.Principal.SecurityIdentifier]::new($sidText)
        $rule = [Security.AccessControl.FileSystemAccessRule]::new(
            $sid,
            [Security.AccessControl.FileSystemRights]::FullControl,
            $inherit,
            [Security.AccessControl.PropagationFlags]::None,
            [Security.AccessControl.AccessControlType]::Allow)
        [void]$dacl.AddAccessRule($rule)
    }
    [IO.Directory]::SetAccessControl($root, $dacl)
    $stream = [IO.File]::Open($file, [IO.FileMode]::CreateNew,
                             [IO.FileAccess]::Write, [IO.FileShare]::None)
    try {
        $marker = [Text.Encoding]::ASCII.GetBytes('TRUSTRIFT-BOUNDARY-MARKER-V1' + [char]10)
        $stream.Write($marker, 0, $marker.Length)
        $stream.Flush()
    }
    finally { $stream.Dispose() }
    Write-Host "Protected marker created: $file"
    Write-Host 'The non-elevated user should now receive ACCESS_DENIED.'
    Write-Warning 'An elevated admin reading this file is expected behavior, NOT a privilege escalation.'
}
catch {
    Write-Warning "Setup failed. Check the newly created research-only folder: $root"
    throw
}
