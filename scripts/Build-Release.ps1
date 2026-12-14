#Requires -Version 5.1
param(
    [string]$CertificateThumbprint = '',
    [string]$TimestampServer = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$dist = Join-Path $root 'dist'

$iscc = @(
    (Join-Path $env:LOCALAPPDATA 'Programs\Inno Setup 6\ISCC.exe'),
    (Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'),
    (Join-Path $env:ProgramFiles 'Inno Setup 6\ISCC.exe')
) | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 (ISCC.exe) not found.' }

$stage = Join-Path ([System.IO.Path]::GetTempPath()) ('ufw-build-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $stage | Out-Null
try {
    foreach ($item in @('ufw.cmd', 'ufw.ps1', 'VERSION', 'README.md', 'CHANGELOG.md', 'LICENSE', 'installer.iss', 'icon.ico',
            'WizardImage.bmp', 'WizardImage-2x.bmp', 'WizardSmall.bmp', 'WizardSmall-2x.bmp', 'lib', 'lang', 'completion')) {
        Copy-Item -LiteralPath (Join-Path $root $item) -Destination $stage -Recurse
    }

    if ($CertificateThumbprint) {
        $scripts = @(Get-ChildItem -LiteralPath $stage -Recurse -Filter '*.ps1' | ForEach-Object FullName)
        & (Join-Path $PSScriptRoot 'Sign-Files.ps1') -Path $scripts -Thumbprint $CertificateThumbprint -TimestampServer $TimestampServer
    }

    & $iscc '/Q' "/O$dist" (Join-Path $stage 'installer.iss')
    if ($LASTEXITCODE -ne 0) { throw "ISCC failed with exit code $LASTEXITCODE." }

    $version = (Get-Content (Join-Path $root 'VERSION') -TotalCount 1).Trim()
    $setup = Join-Path $dist "UFW-Windows-Setup-v$version.exe"
    if ($CertificateThumbprint) {
        & (Join-Path $PSScriptRoot 'Sign-Files.ps1') -Path $setup -Thumbprint $CertificateThumbprint -TimestampServer $TimestampServer
        & (Join-Path $PSScriptRoot 'Test-Signature.ps1') -Path $setup
        if ($LASTEXITCODE -ne 0) { throw 'Signature verification failed.' }
    } else {
        Write-Host 'Unsigned development build.'
    }
    & (Join-Path $PSScriptRoot 'New-Checksums.ps1') -Directory $dist
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}
exit 0
