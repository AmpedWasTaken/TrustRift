<#
.SYNOPSIS
  Safely remove ONLY TrustRift's protected lab fixture from an authorized VM.
.DESCRIPTION
  Requires an elevated console and exact marker contents. Refuses to delete
  other files, reparse points, pre-existing modified content, or parent folders.
#>
[CmdletBinding(SupportsShouldProcess=$true)]
param()
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
if ($env:OS -ne 'Windows_NT') { throw 'Windows only' }
$principal = [Security.Principal.WindowsPrincipal]::new(
    [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'An elevated Administrator token is required.'
}
$common = [Environment]::GetFolderPath([Environment+SpecialFolder]::CommonApplicationData)
if (-not $common) { throw 'ProgramData path is unavailable.' }
$root = Join-Path $common 'TrustRift'
$file = Join-Path $root 'boundary-marker.txt'
if (-not (Test-Path -LiteralPath $root -PathType Container)) {
    throw "No TrustRift research fixture found at $root"
}
$folder = Get-Item -LiteralPath $root -Force
if (($folder.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'Refusing to delete a reparse point.'
}
$contents = @(Get-ChildItem -LiteralPath $root -Force)
if ($contents.Count -ne 1 -or $contents[0].Name -ne 'boundary-marker.txt') {
    throw 'Unexpected files in the fixture directory; refusing cleanup.'
}
if (($contents[0].Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'Marker is a reparse point; refusing cleanup.'
}
$expected = 'TRUSTRIFT-BOUNDARY-MARKER-V1' + [char]10
$actual = [IO.File]::ReadAllText($file, [Text.Encoding]::ASCII)
if ($actual -cne $expected) {
    throw 'Marker content is not the original fixture; refusing cleanup.'
}
if ($PSCmdlet.ShouldProcess($root, 'Remove only the validated TrustRift test fixture')) {
    Remove-Item -LiteralPath $file -Force
    Remove-Item -LiteralPath $root -Force
    Write-Host "Removed validated TrustRift research fixture only: $root"
}
