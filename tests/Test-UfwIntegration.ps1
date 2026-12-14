#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:UFW_ALLOW_FIREWALL_TESTS -ne '1') { Write-Host 'Skipped: runs on CI machines only.'; exit 0 }

$root = Split-Path -Parent $PSScriptRoot
$env:UFW_NO_UPDATE_CHECK = '1'
$backup = Join-Path $env:RUNNER_TEMP 'ufw-integration.json'

function Invoke-Ufw {
    $out = & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $root 'ufw.ps1') @args
    if ($LASTEXITCODE -ne 0) { throw "ufw $args failed: $out" }
    return $out
}
function Get-Rules { return @((Invoke-Ufw --json status | ConvertFrom-Json).data.rules) }
function Assert([bool]$Condition, [string]$Name) {
    if (-not $Condition) { throw "FAIL $Name" }
    Write-Host "PASS $Name"
}

try {
    Invoke-Ufw allow 40123/tcp comment 'integration' | Out-Null
    Invoke-Ufw allow from 192.168.77.0/24 to any port 40124 proto tcp | Out-Null
    Assert ((Get-Rules).Count -eq 2) 'two rules created'
    $again = Invoke-Ufw allow from 192.168.77.0/24 to any port 40124 proto tcp
    Assert (($again -join ' ') -match 'Skipping' -and (Get-Rules).Count -eq 2) 'subnet rule is recognised as existing'

    Invoke-Ufw backup $backup --force | Out-Null
    Invoke-Ufw --force delete allow 40123/tcp | Out-Null
    Invoke-Ufw --force delete allow from 192.168.77.0/24 to any port 40124 proto tcp | Out-Null
    Assert ((Get-Rules).Count -eq 0) 'rules deleted by definition'

    Invoke-Ufw --force restore $backup | Out-Null
    $rules = Get-Rules
    Assert ($rules.Count -eq 2) 'rules restored'
    Assert (@($rules | Where-Object { $_.comment -eq 'integration' }).Count -eq 1) 'comment survives restore'
} finally {
    Get-NetFirewallRule -Name 'UFW-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule
}
