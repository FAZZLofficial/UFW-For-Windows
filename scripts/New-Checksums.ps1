#Requires -Version 5.1
param([string]$Directory = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist'))
$ErrorActionPreference = 'Stop'
$version = (Get-Content (Join-Path (Split-Path -Parent $PSScriptRoot) 'VERSION') -TotalCount 1).Trim()
$name = "UFW-Windows-Setup-v$version.exe"
$file = Join-Path $Directory $name
if (-not (Test-Path -LiteralPath $file)) { throw "Installer not found: $file" }
$hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToLowerInvariant()
[System.IO.File]::WriteAllText((Join-Path $Directory 'SHA256SUMS.txt'), "$hash  $name`n", [System.Text.Encoding]::ASCII)
Write-Host "$hash  $name"
