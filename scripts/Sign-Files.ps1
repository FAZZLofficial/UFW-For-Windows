#Requires -Version 5.1
param(
    [Parameter(Mandatory)][string[]]$Path,
    [Parameter(Mandatory)][string]$Thumbprint,
    [string]$TimestampServer = 'http://timestamp.digicert.com'
)
$ErrorActionPreference = 'Stop'
$certificate = Get-ChildItem Cert:\CurrentUser\My, Cert:\LocalMachine\My -CodeSigningCert |
    Where-Object { $_.Thumbprint -eq $Thumbprint.Replace(' ', '').ToUpperInvariant() } | Select-Object -First 1
if (-not $certificate) { throw "No code signing certificate with thumbprint $Thumbprint." }

foreach ($file in $Path) {
    $result = Set-AuthenticodeSignature -LiteralPath $file -Certificate $certificate -HashAlgorithm SHA256 -TimestampServer $TimestampServer
    if ($result.Status -ne 'Valid') { throw "Signing failed for $file : $($result.Status) $($result.StatusMessage)" }
    Write-Host "Signed $file"
}
