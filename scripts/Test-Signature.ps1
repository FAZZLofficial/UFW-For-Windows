#Requires -Version 5.1
param(
    [Parameter(Mandatory)][string[]]$Path,
    [string]$Publisher = ''
)
$ErrorActionPreference = 'Stop'
$failed = $false
foreach ($file in $Path) {
    $s = Get-AuthenticodeSignature -LiteralPath $file
    $name = if ($s.SignerCertificate) { $s.SignerCertificate.GetNameInfo('SimpleName', $false) } else { '' }
    $ok = $s.Status -eq 'Valid' -and $s.TimeStamperCertificate -and (-not $Publisher -or $name -ceq $Publisher)
    Write-Host ('{0}  {1}  {2}  {3}' -f $(if ($ok) { 'OK  ' } else { 'FAIL' }), $s.Status, $name, $file)
    if (-not $ok) { $failed = $true }
}
if ($failed) { exit 1 }
