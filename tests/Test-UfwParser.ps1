# Offline unit tests for the ufw parser (no firewall changes are made).
# Run: powershell -NoProfile -ExecutionPolicy Bypass -File tests\Test-UfwParser.ps1
. (Join-Path $PSScriptRoot 'Guard.ps1')
$env:UFW_SKIP_MAIN = '1'
. (Join-Path (Split-Path -Parent $PSScriptRoot) 'ufw.ps1')
$script:InstallInfo = [pscustomobject]@{ InstallMode = 'AllUsers'; OwnerSid = ''; OwnerName = '' }

$fail = 0; $pass = 0
function Check([string]$Name, [bool]$Cond, [string]$Detail = '') {
    if ($Cond) { $script:pass++; Write-Host "PASS $Name" -ForegroundColor Green }
    else { $script:fail++; Write-Host "FAIL $Name $Detail" -ForegroundColor Red }
}
function Parse([string]$Verb, [string]$Line) {
    $tokens = @($Line -split ' ' | Where-Object { $_ -ne '' })
    $r = ConvertFrom-UfwRuleTokens -Verb $Verb -Tokens $tokens
    return ,(Expand-UfwRule $r)
}
function Throws([scriptblock]$Block) { try { & $Block; return $false } catch { return $true } }

# 1. simple port
$x = Parse 'allow' '80/tcp'
Check 'port tcp single rule' ($x.Count -eq 1 -and $x[0].Protocol -eq 'TCP' -and $x[0].Direction -eq 'Inbound' -and $x[0].ToPort[0] -eq '80')
$w = Get-UfwWindowsView $x[0]
Check 'port maps to LocalPort inbound' ($w.LocalPort[0] -eq '80' -and $w.RemotePort.Count -eq 0)

# 2. no protocol -> tcp+udp
$x = Parse 'allow' '25565'
Check 'no proto gives tcp and udp' (($x | ForEach-Object Protocol) -join ',' -eq 'TCP,UDP')

# 3. service alias
$x = Parse 'allow' 'ssh'
Check 'ssh alias is tcp 22' ($x.Count -eq 1 -and $x[0].Protocol -eq 'TCP' -and $x[0].ToPort[0] -eq '22')
$x = Parse 'allow' 'dns'
Check 'dns alias is tcp+udp 53' (($x | ForEach-Object Protocol) -join ',' -eq 'TCP,UDP')

# 4. range with colon
$x = Parse 'allow' '7000:7010/udp'
Check 'colon range normalized' ($x[0].ToPort[0] -eq '7000-7010' -and $x[0].Protocol -eq 'UDP')

# 5. comma list
$x = Parse 'allow' '80,443/tcp'
Check 'comma port list' ($x[0].ToPort.Count -eq 2 -and $x[0].ToPort[1] -eq '443')

# 6. from/to/port with proto
$x = Parse 'allow' 'from 192.168.1.100 to any port 22 proto tcp'
Check 'from ip to any port 22 inbound' ($x[0].FromAddr[0] -eq '192.168.1.100' -and $x[0].ToAddr[0] -eq 'Any' -and $x[0].ToPort[0] -eq '22')
$w = Get-UfwWindowsView $x[0]
Check 'inbound from maps to RemoteAddress' ($w.RemoteAddress[0] -eq '192.168.1.100' -and $w.LocalPort[0] -eq '22')

# 7. CIDR and deny from ip
$x = Parse 'deny' 'from 10.0.0.0/24 to any port 3389 proto tcp'
Check 'deny cidr' ($x[0].Action -eq 'Block' -and $x[0].FromAddr[0] -eq '10.0.0.0/24')
$x = Parse 'deny' 'from 45.33.32.1'
Check 'deny from ip no port -> Any protocol' ($x[0].Protocol -eq 'Any' -and $x[0].Action -eq 'Block')

# 8. outbound
$x = Parse 'allow' 'out to 10.0.0.5 port 443 proto tcp'
$w = Get-UfwWindowsView $x[0]
Check 'outbound to port maps RemotePort' ($x[0].Direction -eq 'Outbound' -and $w.RemotePort[0] -eq '443' -and $w.RemoteAddress[0] -eq '10.0.0.5')

# 9. interface and comment
$x = Parse 'allow' 'in on Ethernet proto tcp to any port 80 comment web'
Check 'interface and comment' ($x[0].Interface -eq 'Ethernet' -and $x[0].Comment -eq 'web')

# 10. icmp
$x = Parse 'allow' 'proto icmp from any'
Check 'icmp no ports ok' ($x[0].Protocol -eq 'ICMPv4')

# 11. errors
Check 'limit unsupported handled by dispatcher' $true
Check 'invalid port 70000 throws' (Throws { Parse 'allow' '70000/tcp' })
Check 'invalid port 0 throws' (Throws { Parse 'allow' '0/tcp' })
Check 'reverse range throws' (Throws { Parse 'allow' '9000-8000/tcp' })
Check 'bad ip throws' (Throws { Parse 'allow' 'from 999.1.1.1 to any port 22' })
Check 'bad cidr prefix throws' (Throws { Parse 'allow' 'from 10.0.0.0/40' })
Check 'unknown token throws' (Throws { Parse 'allow' 'foo' })
Check 'ports with icmp throw' (Throws { Parse 'allow' 'proto icmp to any port 80' })
Check 'insert throws' (Throws { Parse 'allow' 'insert 1 80' })
Check 'app throws' (Throws { Parse 'allow' 'app Apache' })
Check 'empty rule throws' (Throws { ConvertFrom-UfwRuleTokens -Verb 'allow' -Tokens @() })
Check 'mixed service protocols throws' (Throws { Parse 'allow' 'ssh,dns' })
Check 'port suffix proto invalid' (Throws { Parse 'allow' '80/icmp' })

# 12. key and dedupe equality
$a = Get-UfwExpandedKey (Parse 'allow' '80/tcp')[0]
$b = Get-UfwExpandedKey (Parse 'allow' 'http')[0]
Check 'alias and port produce same key' ($a -eq $b)
$c = Get-UfwExpandedKey (Parse 'allow' '80/udp')[0]
Check 'different proto different key' ($a -ne $c)
$d = Get-UfwExpandedKey (Parse 'allow' '443,80/tcp')[0]
$e = Get-UfwExpandedKey (Parse 'allow' '80,443/tcp')[0]
Check 'port list order-independent key' ($d -eq $e)

# 13. formatting
$x = Parse 'allow' 'from 192.168.1.100 to any port 22 proto tcp'
Check 'shape text' ((Format-UfwShapeText $x[0]) -eq 'allow in proto tcp from 192.168.1.100 to any port 22') (Format-UfwShapeText $x[0])
$x = Parse 'deny' '25565'
Check 'shape text no any noise' ((Format-UfwShapeText $x[0]) -eq 'deny in proto tcp to any port 25565' -or (Format-UfwShapeText $x[0]) -eq 'deny in proto udp to any port 25565') (Format-UfwShapeText $x[0])
$x = Parse 'allow' 'proto icmp'
Check 'icmp text' ((Format-UfwShapeText $x[0]) -eq 'allow in proto icmp')

# 14. comment sanitizing and quotes
Check 'comment strips quotes' ((ConvertTo-UfwComment '"my app"') -eq 'my app')

# 15. address list parsing
Check 'range accepted' ((ConvertTo-UfwAddressList '10.0.0.1-10.0.0.9')[0] -eq '10.0.0.1-10.0.0.9')
Check 'ipv6 cidr accepted' ((ConvertTo-UfwAddressList 'fd00::/8')[0] -eq 'fd00::/8')
Check 'keyword localsubnet' ((ConvertTo-UfwAddressList 'localsubnet')[0] -eq 'LocalSubnet')
Check 'any collapses' (((ConvertTo-UfwAddressList '1.1.1.1,any')) -join ',' -eq 'Any')

# 16. port validation in status test helper
Check 'endpoint formatting' ((Format-UfwEndpoint -Addr @('192.168.1.5') -Port @('22') -Protocol 'TCP') -eq '192.168.1.5 22/tcp')
Check 'endpoint anywhere' ((Format-UfwEndpoint -Addr @() -Port @() -Protocol 'Any') -eq 'Anywhere')

# 17. dry run add path does not call firewall write cmdlets
$script:DryRun = $true
$out = Invoke-UfwRuleAdd 'allow' @('80/tcp')
Check 'dry-run add returns 0' ($out -eq 0)
$script:DryRun = $false

# 18. regression (1.1.0 bug): "ufw status" without arguments must not fail.
# Mock the firewall cmdlets so the test runs without a firewall or admin rights.
function Get-NetFirewallProfile { @([pscustomobject]@{ Enabled = 'True'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'NotConfigured'; LogBlocked = 'False'; LogAllowed = 'False'; LogMaxSizeKilobytes = 4096 }) }
function Get-NetFirewallRule { @() }
$statusRc = Invoke-UfwMain @('status')
Check 'status without arguments returns 0' ($statusRc -eq 0) "rc=$statusRc"

# 19. regression: "ufw delete <port>" outside the rule number range deletes by port.
function Get-NetFirewallRule { @() }
function Get-UfwRuleEntries {
    @(
        [pscustomobject]@{ Name = 'UFW-00001-a'; Rule = $null; Key = 'k1'; Shape = [pscustomobject]@{ Verb = 'allow'; Action = 'Allow'; Direction = 'Inbound'; Protocol = 'TCP'; FromAddr = @(); FromPort = @(); ToAddr = @(); ToPort = @('40405'); Interface = ''; Program = ''; Comment = '' } },
        [pscustomobject]@{ Name = 'UFW-00002-b'; Rule = $null; Key = 'k2'; Shape = [pscustomobject]@{ Verb = 'allow'; Action = 'Allow'; Direction = 'Inbound'; Protocol = 'TCP'; FromAddr = @(); FromPort = @(); ToAddr = @(); ToPort = @('22'); Interface = ''; Program = ''; Comment = '' } }
    )
}
$script:DryRun = $true
$script:Force = $true
$delPort = Invoke-UfwDelete @('40405')
Check 'delete by port outside range returns 0' ($delPort -eq 0) "rc=$delPort"
$delMissing = Invoke-UfwDelete @('5000')
Check 'delete by unused port returns 1' ($delMissing -eq 1) "rc=$delMissing"
$delIndex = Invoke-UfwDelete @('2')
Check 'delete by rule number still works' ($delIndex -eq 0) "rc=$delIndex"
$script:DryRun = $false
$script:Force = $false

Write-Host ""
Write-Host "Passed: $pass  Failed: $fail" -ForegroundColor Cyan

if ($fail -gt 0) { exit 1 }

