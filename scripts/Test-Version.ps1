#Requires -Version 5.1
param([string]$Tag = '')
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$version = (Get-Content (Join-Path $root 'VERSION') -TotalCount 1).Trim()
$problems = @()
if ($version -notmatch '^\d+\.\d+\.\d+$') { $problems += "VERSION '$version' is not a stable semantic version." }
if ((Get-Content (Join-Path $root 'CHANGELOG.md') -Raw) -notmatch "(?m)^## \[$([regex]::Escape($version))\]") {
    $problems += "CHANGELOG.md has no section for $version."
}
if ($Tag -and $Tag -ne "v$version") { $problems += "Tag '$Tag' does not match VERSION $version." }
if ($problems) {
    $problems | ForEach-Object { Write-Host "ERROR: $_" }
    exit 1
}
Write-Host "Version $version is consistent."
