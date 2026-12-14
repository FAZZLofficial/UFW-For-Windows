#Requires -Version 5.1
param(
    [string]$InstallerPath = '',
    [string]$OutputDirectory = '',
    [string]$ReleaseDate = (Get-Date -Format 'yyyy-MM-dd')
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$version = (Get-Content (Join-Path $root 'VERSION') -TotalCount 1).Trim()
if (-not $InstallerPath) { $InstallerPath = Join-Path $root "dist\UFW-Windows-Setup-v$version.exe" }
if (-not (Test-Path -LiteralPath $InstallerPath)) { throw "Installer not found: $InstallerPath" }
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $root "dist\winget\manifests\f\FAZZL\UFW\$version" }
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

$hash = (Get-FileHash -LiteralPath $InstallerPath -Algorithm SHA256).Hash
$repo = 'https://github.com/FAZZLofficial/UFW-For-Windows'
$url = "$repo/releases/download/v$version/UFW-Windows-Setup-v$version.exe"
$productCode = '{E68BC201-9F24-4B2E-8E1A-8519B53EFA32}_is1'
$schema = '1.12.0'

$common = @"
PackageIdentifier: FAZZL.UFW
PackageVersion: $version
"@

$versionManifest = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.version.$schema.schema.json
$common
DefaultLocale: en-US
ManifestType: version
ManifestVersion: $schema
"@

$installerManifest = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.installer.$schema.schema.json
$common
MinimumOSVersion: 10.0.0.0
InstallerType: inno
InstallModes:
- interactive
- silent
- silentWithProgress
UpgradeBehavior: install
Commands:
- ufw
ProductCode: '$productCode'
ReleaseDate: $ReleaseDate
AppsAndFeaturesEntries:
- ProductCode: '$productCode'
Installers:
- Architecture: neutral
  Scope: user
  InstallerUrl: $url
  InstallerSha256: $hash
  InstallerSwitches:
    Custom: /CURRENTUSER /SOURCE=winget
- Architecture: neutral
  Scope: machine
  InstallerUrl: $url
  InstallerSha256: $hash
  ElevationRequirement: elevatesSelf
  InstallerSwitches:
    Custom: /ALLUSERS /SOURCE=winget
ManifestType: installer
ManifestVersion: $schema
"@

$localeManifest = @"
# yaml-language-server: `$schema=https://aka.ms/winget-manifest.defaultLocale.$schema.schema.json
$common
PackageLocale: en-US
Publisher: FAZZL
PublisherUrl: https://www.fazzl.dev
PublisherSupportUrl: $repo/issues
Author: FAZZLofficial
PackageName: UFW for Windows
PackageUrl: $repo
License: GPL-3.0
LicenseUrl: $repo/blob/main/LICENSE
ShortDescription: Linux UFW style command line for Windows Defender Firewall.
Description: Manage Windows Defender Firewall with familiar ufw commands such as "ufw allow 80/tcp" and "ufw status".
Moniker: ufw
Tags:
- cli
- firewall
- powershell
- security
- ufw
- windows-server
ReleaseNotesUrl: $repo/releases/tag/v$version
ManifestType: defaultLocale
ManifestVersion: $schema
"@

$encoding = New-Object System.Text.UTF8Encoding($false)
$files = @{
    'FAZZL.UFW.yaml'              = $versionManifest
    'FAZZL.UFW.installer.yaml'    = $installerManifest
    'FAZZL.UFW.locale.en-US.yaml' = $localeManifest
}
foreach ($name in $files.Keys) {
    [System.IO.File]::WriteAllText((Join-Path $OutputDirectory $name), ($files[$name] -replace "`r`n", "`n") + "`n", $encoding)
}
Write-Host "Manifests written to $OutputDirectory"
