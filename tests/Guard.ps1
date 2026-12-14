foreach ($name in @('New-NetFirewallRule', 'Remove-NetFirewallRule', 'Set-NetFirewallRule', 'Set-NetFirewallProfile', 'Enable-NetFirewallRule', 'Disable-NetFirewallRule')) {
    Set-Item -Path "function:global:$name" -Value ([scriptblock]::Create("throw 'BLOCKED: $name must not run in tests'"))
}
$env:UFW_NO_UPDATE_CHECK = '1'
$env:UFW_LANG = ''
$env:UFW_CONFIG_DIR = Join-Path ([System.IO.Path]::GetTempPath()) ('ufw-test-' + [guid]::NewGuid().ToString('N'))
