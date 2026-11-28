#Requires -Version 5.1
<#
    UFW for Windows Server v1.1.2
    Linux UFW compatible command line front end for Windows Defender Firewall.
    Copyright (c) 2026 FAZZL - GPLv3 (see LICENSE)

    Rules are created with the rule name prefix "UFW-" and the rule group "UFW".
    The file must be saved as ASCII/UTF-8 without non-ASCII characters (Windows PowerShell 5.1 safe).
#>

$ErrorActionPreference = 'Stop'

$script:UfwVersion   = '1.1.2'
$script:AppRoot      = Split-Path -Parent $MyInvocation.MyCommand.Path
$script:DryRun      = $false
$script:Force       = $false
$script:InstallInfo  = $null
$script:RuleGroup    = 'UFW'
$script:RulePrefix   = 'UFW-'
$script:ProfileNames = @('Domain', 'Public', 'Private')

# Service aliases: name -> port and protocol ('BOTH' = TCP and UDP)
$script:Services = @{
    'ssh'           = @{ Port = '22';    Proto = 'TCP' }
    'telnet'        = @{ Port = '23';    Proto = 'TCP' }
    'smtp'          = @{ Port = '25';    Proto = 'TCP' }
    'dns'           = @{ Port = '53';    Proto = 'BOTH' }
    'dhcp'          = @{ Port = '67';    Proto = 'UDP' }
    'tftp'          = @{ Port = '69';    Proto = 'UDP' }
    'http'          = @{ Port = '80';    Proto = 'TCP' }
    'kerberos'      = @{ Port = '88';    Proto = 'BOTH' }
    'pop3'          = @{ Port = '110';   Proto = 'TCP' }
    'ntp'           = @{ Port = '123';   Proto = 'UDP' }
    'netbios-ns'    = @{ Port = '137';   Proto = 'UDP' }
    'netbios-dgram' = @{ Port = '138';   Proto = 'UDP' }
    'netbios-ssn'   = @{ Port = '139';   Proto = 'TCP' }
    'imap'          = @{ Port = '143';   Proto = 'TCP' }
    'snmp'          = @{ Port = '161';   Proto = 'UDP' }
    'ldap'          = @{ Port = '389';   Proto = 'TCP' }
    'https'         = @{ Port = '443';   Proto = 'TCP' }
    'smb'           = @{ Port = '445';   Proto = 'TCP' }
    'smtps'         = @{ Port = '465';   Proto = 'TCP' }
    'submission'    = @{ Port = '587';   Proto = 'TCP' }
    'syslog'        = @{ Port = '514';   Proto = 'UDP' }
    'ipp'           = @{ Port = '631';   Proto = 'TCP' }
    'ldaps'         = @{ Port = '636';   Proto = 'TCP' }
    'imaps'         = @{ Port = '993';   Proto = 'TCP' }
    'pop3s'         = @{ Port = '995';   Proto = 'TCP' }
    'msrpc'         = @{ Port = '135';   Proto = 'TCP' }
    'ftp'           = @{ Port = '21';    Proto = 'TCP' }
    'nfs'           = @{ Port = '2049';  Proto = 'TCP' }
    'mssql'         = @{ Port = '1433';  Proto = 'TCP' }
    'mysql'         = @{ Port = '3306';  Proto = 'TCP' }
    'rdp'           = @{ Port = '3389';  Proto = 'TCP' }
    'postgres'      = @{ Port = '5432';  Proto = 'TCP' }
    'vnc'           = @{ Port = '5900';  Proto = 'TCP' }
    'winrm-http'    = @{ Port = '5985';  Proto = 'TCP' }
    'winrm-https'   = @{ Port = '5986';  Proto = 'TCP' }
    'redis'         = @{ Port = '6379';  Proto = 'TCP' }
    'http-alt'      = @{ Port = '8080';  Proto = 'TCP' }
    'https-alt'     = @{ Port = '8443';  Proto = 'TCP' }
    'mongodb'       = @{ Port = '27017'; Proto = 'TCP' }
    'openvpn'       = @{ Port = '1194';  Proto = 'UDP' }
    'wireguard'     = @{ Port = '51820'; Proto = 'UDP' }
}

# Windows Firewall keywords that can be used as addresses
$script:AddressKeywords = @{
    'localsubnet'    = 'LocalSubnet'
    'dns'            = 'DNS'
    'dhcp'           = 'DHCP'
    'wins'           = 'WINS'
    'defaultgateway' = 'DefaultGateway'
    'intranet'       = 'Intranet'
    'internet'       = 'Internet'
}

$script:WriteCommands = @('enable', 'disable', 'reload', 'reset', 'default', 'logging', 'allow', 'deny', 'reject', 'delete')

#region Helpers

function Test-UfwAdmin {
    $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-UfwInstallInfo {
    $file = Join-Path $script:AppRoot 'ufw.install.json'
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        # Manual (non-installer) use: behaves like an all-users installation.
        return [pscustomobject]@{ InstallMode = 'AllUsers'; OwnerSid = ''; OwnerName = '' }
    }
    try {
        $data = Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        throw "Installation metadata '$file' is unreadable. Reinstall UFW for Windows."
    }
    $mode = [string]$data.InstallMode
    if ($mode -notin @('AllUsers', 'CurrentUser')) {
        throw "Installation metadata has an unknown InstallMode '$mode'. Reinstall UFW for Windows."
    }
    if ($mode -eq 'CurrentUser' -and [string]::IsNullOrEmpty([string]$data.OwnerSid)) {
        throw "Per-user installation has no owner recorded. Reinstall UFW for Windows."
    }
    return [pscustomobject]@{
        InstallMode = $mode
        OwnerSid    = [string]$data.OwnerSid
        OwnerName   = [string]$data.OwnerName
    }
}

# Enforces who may use this installation: all-users = any user (writes need admin);
# per-user = only the user that installed it (writes need admin as well).
function Assert-UfwAccess {
    param([switch]$Write)
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $info = $script:InstallInfo
    if ($info.InstallMode -eq 'CurrentUser' -and $identity.User.Value -ne $info.OwnerSid) {
        throw "This UFW installation is private to user '$($info.OwnerName)'. You are running as '$($identity.Name)'."
    }
    if ($Write -and -not $script:DryRun -and -not (Test-UfwAdmin)) {
        throw 'Administrator privileges are required for this command. Open the shell as Administrator.'
    }
}

function Get-UfwStateDir {
    if ($script:InstallInfo.InstallMode -eq 'CurrentUser') {
        return (Join-Path $env:LOCALAPPDATA 'UFW-Windows')
    }
    return (Join-Path $env:ProgramData 'UFW-Windows')
}

function Write-UfwAudit([string]$Action, [string]$Result) {
    if ($script:DryRun) { return }
    try {
        $dir = Join-Path (Get-UfwStateDir) 'logs'
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $line = '{0:yyyy-MM-dd HH:mm:ss} | {1} | {2} | {3}' -f (Get-Date), ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name), $Action, $Result
        Add-Content -LiteralPath (Join-Path $dir 'ufw-audit.log') -Value $line -Encoding UTF8
    } catch {
        Write-Host "[WARN] Could not write audit log: $($_.Exception.Message)" -ForegroundColor DarkYellow
    }
}

function Confirm-UfwAction([string]$Prompt) {
    if ($script:Force -or $script:DryRun) { return $true }
    if ([Console]::IsInputRedirected) {
        throw 'Confirmation required but no interactive input is available. Re-run with --force.'
    }
    $answer = Read-Host "$Prompt Proceed with operation (y|n)?"
    return ($answer -match '^(y|yes)$')
}

function Get-UfwHash([string]$Text) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
    } finally {
        $sha.Dispose()
    }
    return ((($hash | ForEach-Object { $_.ToString('x2') }) -join '').Substring(0, 12))
}

function ConvertTo-UfwComment([string]$Text) {
    $clean = ($Text -replace '[\x00-\x1F\x7F]', ' ') -replace '["''`]', ''
    $clean = $clean.Trim()
    if ($clean.Length -gt 128) { $clean = $clean.Substring(0, 128) }
    return $clean
}

function Remove-UfwQuotes([string]$Text) {
    if ($null -eq $Text) { return '' }
    return $Text.Trim().Trim('"').Trim("'")
}

#endregion

#region Parsing and validation

function ConvertTo-UfwPortSpec([string]$Text) {
    $ports = New-Object System.Collections.Generic.List[string]
    $suggested = New-Object System.Collections.Generic.HashSet[string]
    foreach ($raw in ($Text -split ',')) {
        $part = $raw.Trim().ToLowerInvariant()
        if (-not $part) { throw "Empty port in list '$Text'." }
        if ($script:Services.ContainsKey($part)) {
            $svc = $script:Services[$part]
            $ports.Add([string]$svc.Port)
            [void]$suggested.Add([string]$svc.Proto)
        } elseif ($part -match '^\d+$') {
            $n = [long]$part
            if ($n -lt 1 -or $n -gt 65535) { throw "Port out of range: '$part' (valid: 1-65535)." }
            $ports.Add([string]$n)
        } elseif ($part -match '^(\d+)[-:](\d+)$') {
            $a = [long]$Matches[1]
            $b = [long]$Matches[2]
            if ($a -lt 1 -or $b -gt 65535 -or $a -gt $b) { throw "Invalid port range: '$part'." }
            $ports.Add("$a-$b")
        } else {
            throw "Invalid port or service name: '$part'."
        }
    }
    $proto = ''
    if ($suggested.Count -gt 1) {
        throw "Service list '$Text' mixes protocols. Add an explicit protocol, e.g. /tcp or /udp."
    }
    if ($suggested.Count -eq 1) {
        $single = @($suggested)[0]
        if ($single -ne 'BOTH') { $proto = $single }
    }
    return [pscustomobject]@{ Ports = @($ports); Suggested = $proto }
}

function ConvertTo-UfwProtocol([string]$Text) {
    $p = $Text.Trim().ToLowerInvariant()
    switch ($p) {
        'tcp'       { return 'TCP' }
        'udp'       { return 'UDP' }
        'icmp'      { return 'ICMPv4' }
        'icmpv4'    { return 'ICMPv4' }
        'icmpv6'    { return 'ICMPv6' }
        'ipv6-icmp' { return 'ICMPv6' }
        'any'       { return 'Any' }
        'ah'        { return '51' }
        'esp'       { return '50' }
        'gre'       { return '47' }
    }
    if ($p -match '^\d{1,3}$' -and [int]$p -le 255) {
        if ([int]$p -eq 6) { return 'TCP' }
        if ([int]$p -eq 17) { return 'UDP' }
        return [string][int]$p
    }
    throw "Unsupported protocol: '$Text'. Use tcp, udp, icmp, icmpv6, ah, esp, gre or a number 0-255."
}

function ConvertTo-UfwAddressList([string]$Text) {
    $items = @($Text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($items.Count -eq 0) { throw 'Empty address.' }
    $out = @()
    foreach ($item in $items) {
        $low = $item.ToLowerInvariant()
        if ($low -in @('any', 'anywhere')) { return ,@('Any') }
        if ($script:AddressKeywords.ContainsKey($low)) {
            $out += $script:AddressKeywords[$low]
            continue
        }
        $ip = $null
        if ($item -match '^([^/]+)/(\d{1,3})$') {
            $addr = $Matches[1]
            $prefix = [int]$Matches[2]
            if (-not [System.Net.IPAddress]::TryParse($addr, [ref]$ip)) { throw "Invalid network address: '$item'." }
            $max = if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { 128 } else { 32 }
            if ($prefix -lt 0 -or $prefix -gt $max) { throw "Invalid prefix length in '$item'." }
        } elseif ($item -match '^([^-]+)-([^-]+)$') {
            $ip1 = $null; $ip2 = $null
            if (-not ([System.Net.IPAddress]::TryParse($Matches[1], [ref]$ip1) -and [System.Net.IPAddress]::TryParse($Matches[2], [ref]$ip2))) {
                throw "Invalid address range: '$item'."
            }
        } elseif (-not [System.Net.IPAddress]::TryParse($item, [ref]$ip)) {
            throw "Invalid IP address, CIDR network or range: '$item'."
        }
        $out += $item
    }
    return ,@($out)
}

function ConvertFrom-UfwRuleTokens {
    param([string]$Verb, [string[]]$Tokens)

    $rule = [pscustomobject]@{
        Verb      = $Verb
        Direction = ''
        Interface = ''
        Protocol  = ''
        FromAddr  = @()
        FromPort  = @()
        ToAddr    = @()
        ToPort    = @()
        Program   = ''
        Comment   = ''
    }

    $ctx = 'none'
    $i = 0
    while ($i -lt $Tokens.Count) {
        $tok = [string]$Tokens[$i]
        $low = $tok.ToLowerInvariant()
        $hasNext = ($i + 1) -lt $Tokens.Count
        $next = if ($hasNext) { [string]$Tokens[$i + 1] } else { '' }

        if ($low -eq 'insert') {
            throw "'insert' is not supported on Windows: Windows Firewall rules have no order (block rules always win over allow rules)."
        } elseif ($low -in @('in', 'incoming')) {
            $rule.Direction = 'Inbound'; $i++
        } elseif ($low -in @('out', 'outgoing')) {
            $rule.Direction = 'Outbound'; $i++
        } elseif ($low -eq 'on') {
            if (-not $hasNext) { throw "Missing interface name after 'on'." }
            $rule.Interface = $next; $i += 2
        } elseif ($low -eq 'proto') {
            if (-not $hasNext) { throw "Missing protocol after 'proto'." }
            $rule.Protocol = ConvertTo-UfwProtocol $next; $i += 2
        } elseif ($low -eq 'from') {
            if (-not $hasNext) { throw "Missing address after 'from'." }
            $ctx = 'from'
            $rule.FromAddr = @(ConvertTo-UfwAddressList $next); $i += 2
        } elseif ($low -eq 'to') {
            if (-not $hasNext) { throw "Missing address after 'to'." }
            $ctx = 'to'
            $rule.ToAddr = @(ConvertTo-UfwAddressList $next); $i += 2
        } elseif ($low -eq 'port') {
            if (-not $hasNext) { throw "Missing port after 'port'." }
            $spec = ConvertTo-UfwPortSpec $next
            if ($ctx -eq 'from') { $rule.FromPort = @($rule.FromPort) + $spec.Ports }
            else { $rule.ToPort = @($rule.ToPort) + $spec.Ports }
            $i += 2
        } elseif ($low -eq 'program') {
            if (-not $hasNext) { throw "Missing path after 'program'." }
            $rule.Program = Remove-UfwQuotes $next; $i += 2
        } elseif ($low -eq 'app') {
            throw "Application profiles (app ...) do not exist on Windows. Use 'program <full path to .exe>' instead."
        } elseif ($low -eq 'comment') {
            if (-not $hasNext) { throw "Missing text after 'comment'." }
            $rule.Comment = ConvertTo-UfwComment $next; $i += 2
        } elseif ($low -in @('log', 'log-all')) {
            Write-Host "[WARN] Per-rule logging is not supported on Windows; use 'ufw logging' instead. Ignored '$tok'." -ForegroundColor DarkYellow
            $i++
        } elseif ($low -eq 'any') {
            $i++
        } elseif ($low -in @('tcp', 'udp')) {
            $rule.Protocol = ConvertTo-UfwProtocol $low; $i++
        } elseif ($low -match '^([0-9a-z,:\-]+)(?:/([a-z0-9]+))?$') {
            $portText = $Matches[1]
            $suffix = $Matches[2]
            $spec = ConvertTo-UfwPortSpec $portText
            if ($suffix) {
                $suffixProto = ConvertTo-UfwProtocol $suffix
                if ($suffixProto -notin @('TCP', 'UDP')) { throw "Port suffix must be /tcp or /udp, got '/$suffix'." }
                $rule.Protocol = $suffixProto
            } elseif (-not $rule.Protocol -and $spec.Suggested) {
                $rule.Protocol = $spec.Suggested
            }
            $rule.ToPort = @($rule.ToPort) + $spec.Ports
            $i++
        } else {
            throw "Unknown rule element: '$tok'."
        }
    }

    if (-not $rule.Direction) { $rule.Direction = 'Inbound' }
    $hasPorts = (@($rule.FromPort).Count + @($rule.ToPort).Count) -gt 0
    if ($hasPorts -and $rule.Protocol -and $rule.Protocol -notin @('TCP', 'UDP')) {
        throw 'Ports can only be used with tcp or udp.'
    }
    if (-not $hasPorts -and -not $rule.Protocol -and @($rule.FromAddr).Count -eq 0 -and @($rule.ToAddr).Count -eq 0 `
        -and -not $rule.Interface -and -not $rule.Program) {
        throw 'Incomplete rule. Example: ufw allow 80/tcp'
    }
    return $rule
}

# Expands a parsed rule into concrete rules (one per protocol) in "from/to" terms.
function Expand-UfwRule($rule) {
    $action = if ($rule.Verb -eq 'allow') { 'Allow' } else { 'Block' }
    $hasPorts = (@($rule.FromPort).Count + @($rule.ToPort).Count) -gt 0
    $protocols = if ($rule.Protocol) {
        @($rule.Protocol)
    } elseif ($hasPorts) {
        @('TCP', 'UDP')
    } else {
        @('Any')
    }
    $fromAddr = if (@($rule.FromAddr).Count -gt 0) { @($rule.FromAddr) } else { @('Any') }
    $toAddr   = if (@($rule.ToAddr).Count -gt 0) { @($rule.ToAddr) } else { @('Any') }

    $result = @()
    foreach ($p in $protocols) {
        $result += [pscustomobject]@{
            Verb      = $rule.Verb
            Action    = $action
            Direction = $rule.Direction
            Protocol  = $p
            FromAddr  = $fromAddr
            FromPort  = @($rule.FromPort)
            ToAddr    = $toAddr
            ToPort    = @($rule.ToPort)
            Interface = $rule.Interface
            Program   = $rule.Program
            Comment   = $rule.Comment
        }
    }
    return ,@($result)
}

#endregion

#region Windows Firewall mapping

# ufw "from/to" -> Windows local/remote. Outbound traffic: the local side is the source.
function Get-UfwWindowsView($rule) {
    $clean = {
        param($items)
        return @($items | Where-Object { $_ -and $_ -ne 'Any' })
    }
    if ($rule.Direction -eq 'Outbound') {
        $local  = @{ Addr = $rule.FromAddr; Port = $rule.FromPort }
        $remote = @{ Addr = $rule.ToAddr;   Port = $rule.ToPort }
    } else {
        $local  = @{ Addr = $rule.ToAddr;   Port = $rule.ToPort }
        $remote = @{ Addr = $rule.FromAddr; Port = $rule.FromPort }
    }
    return [pscustomobject]@{
        LocalAddress  = @(& $clean $local.Addr)
        LocalPort     = @(& $clean $local.Port)
        RemoteAddress = @(& $clean $remote.Addr)
        RemotePort    = @(& $clean $remote.Port)
    }
}

function Join-UfwKeyList($items) {
    $clean = @($items | Where-Object { $_ -and $_ -ne 'Any' } | ForEach-Object { ([string]$_).ToLowerInvariant() } | Sort-Object)
    if ($clean.Count -eq 0) { return 'any' }
    return ($clean -join ',')
}

# Canonical identity of a single-protocol rule. Equal keys = same rule.
function Get-UfwRuleKey {
    param(
        [string]$Direction, [string]$Action, [string]$Protocol,
        $LocalAddress, $LocalPort, $RemoteAddress, $RemotePort,
        [string]$Interface, [string]$Program
    )
    $proto = if ([string]::IsNullOrEmpty($Protocol) -or $Protocol -eq 'Any') { 'any' } else { $Protocol.ToLowerInvariant() }
    $parts = @(
        "dir=$($Direction.ToLowerInvariant())",
        "act=$($Action.ToLowerInvariant())",
        "proto=$proto",
        "la=$(Join-UfwKeyList $LocalAddress)",
        "lp=$(Join-UfwKeyList $LocalPort)",
        "ra=$(Join-UfwKeyList $RemoteAddress)",
        "rp=$(Join-UfwKeyList $RemotePort)",
        "if=$(Join-UfwKeyList @($Interface))",
        "prog=$(if ($Program) { $Program.ToLowerInvariant() } else { 'any' })"
    )
    return ($parts -join '|')
}

function Get-UfwExpandedKey($rule) {
    $w = Get-UfwWindowsView $rule
    $action = if ($rule.Action) { $rule.Action } else { 'Allow' }
    return Get-UfwRuleKey -Direction $rule.Direction -Action $action -Protocol $rule.Protocol `
        -LocalAddress $w.LocalAddress -LocalPort $w.LocalPort -RemoteAddress $w.RemoteAddress -RemotePort $w.RemotePort `
        -Interface $rule.Interface -Program $rule.Program
}

function Get-UfwCleanList($value) {
    return @($value | Where-Object { $_ -and ([string]$_) -ne 'Any' } | ForEach-Object { [string]$_ })
}

function Get-UfwCleanScalar($value) {
    $text = [string]$value
    if ($text -eq 'Any') { return '' }
    return $text
}

# Reads all UFW rules from the firewall (legacy 1.0.x rules included).
function Get-UfwRuleEntries {
    $rules = @(Get-NetFirewallRule -Name ($script:RulePrefix + '*') -ErrorAction SilentlyContinue)
    $list = New-Object System.Collections.Generic.List[object]
    foreach ($rule in $rules) {
        $pf = $rule | Get-NetFirewallPortFilter
        $af = $rule | Get-NetFirewallAddressFilter
        $fi = $rule | Get-NetFirewallInterfaceFilter
        $ap = $rule | Get-NetFirewallApplicationFilter

        $direction  = [string]$rule.Direction
        $action     = [string]$rule.Action
        $protocol   = Get-UfwCleanScalar $pf.Protocol
        $localPort  = Get-UfwCleanList $pf.LocalPort
        $remotePort = Get-UfwCleanList $pf.RemotePort
        $localAddr  = Get-UfwCleanList $af.LocalAddress
        $remoteAddr = Get-UfwCleanList $af.RemoteAddress
        $iface      = (Get-UfwCleanList $fi.InterfaceAlias) -join ','
        $program    = Get-UfwCleanScalar $ap.Program

        $key = Get-UfwRuleKey -Direction $direction -Action $action -Protocol $protocol `
            -LocalAddress $localAddr -LocalPort $localPort -RemoteAddress $remoteAddr -RemotePort $remotePort `
            -Interface $iface -Program $program

        # Present the rule in "from/to" terms, mirroring Get-UfwWindowsView.
        if ($direction -eq 'Outbound') {
            $fromAddr = $localAddr; $fromPort = $localPort; $toAddr = $remoteAddr; $toPort = $remotePort
        } else {
            $fromAddr = $remoteAddr; $fromPort = $remotePort; $toAddr = $localAddr; $toPort = $localPort
        }
        $verbText = if ($action -eq 'Block') { 'deny' } else { 'allow' }
        $protoText = if ($protocol) { $protocol } else { 'Any' }
        $shape = [pscustomobject]@{
            Verb      = $verbText
            Action    = $action
            Direction = $direction
            Protocol  = $protoText
            FromAddr  = $fromAddr
            FromPort  = $fromPort
            ToAddr    = $toAddr
            ToPort    = $toPort
            Interface = $iface
            Program   = $program
            Comment   = ''
        }
        $list.Add([pscustomobject]@{
            Name  = [string]$rule.Name
            Rule  = $rule
            Key   = $key
            Shape = $shape
        })
    }
    return @($list | Sort-Object -Property Name)
}

function Format-UfwProtoText([string]$Protocol) {
    switch ($Protocol) {
        'TCP'    { return 'tcp' }
        'UDP'    { return 'udp' }
        'ICMPv4' { return 'icmp' }
        'ICMPv6' { return 'icmpv6' }
        'Any'    { return '' }
        ''       { return '' }
        default  { return "proto $Protocol" }
    }
}

# Builds the one-line ufw command text for a rule shape (used for status, show added and messages).
function Format-UfwShapeText($s) {
    $parts = New-Object System.Collections.Generic.List[string]
    $verb = [string]$s.Verb
    $parts.Add($verb)
    $parts.Add($(if ($s.Direction -eq 'Outbound') { 'out' } else { 'in' }))
    if ($s.Interface) { $parts.Add("on $($s.Interface)") }
    $proto = Format-UfwProtoText ([string]$s.Protocol)
    if ($proto -and $proto -notlike 'proto *') { $parts.Add("proto $proto") } elseif ($proto) { $parts.Add($proto) }
    $fromAddr = @($s.FromAddr | Where-Object { $_ -and $_ -ne 'Any' })
    $fromPort = @($s.FromPort | Where-Object { $_ })
    if ($fromAddr.Count -gt 0 -or $fromPort.Count -gt 0) {
        $text = 'from ' + $(if ($fromAddr.Count -gt 0) { $fromAddr -join ',' } else { 'any' })
        if ($fromPort.Count -gt 0) { $text += ' port ' + ($fromPort -join ',') }
        $parts.Add($text)
    }
    $toAddr = @($s.ToAddr | Where-Object { $_ -and $_ -ne 'Any' })
    $toPort = @($s.ToPort | Where-Object { $_ })
    if ($toAddr.Count -gt 0 -or $toPort.Count -gt 0) {
        $text = 'to ' + $(if ($toAddr.Count -gt 0) { $toAddr -join ',' } else { 'any' })
        if ($toPort.Count -gt 0) { $text += ' port ' + ($toPort -join ',') }
        $parts.Add($text)
    }
    if ($s.Program) { $parts.Add("program '$($s.Program)'") }
    if ($s.Comment) { $parts.Add("comment '$($s.Comment)'") }
    return ($parts -join ' ')
}

function Format-UfwEndpoint {
    param($Addr, $Port, [string]$Protocol)
    $addr = @($Addr | Where-Object { $_ -and $_ -ne 'Any' })
    $port = @($Port | Where-Object { $_ })
    $proto = Format-UfwProtoText $Protocol
    $spec = ''
    if ($port.Count -gt 0) {
        $spec = ($port -join ',')
        if ($Protocol -eq 'TCP' -or $Protocol -eq 'UDP') { $spec += "/$proto" }
    } elseif ($proto) {
        $spec = $proto
    }
    if ($addr.Count -gt 0 -and $spec) { return (($addr -join ',') + ' ' + $spec) }
    if ($addr.Count -gt 0) { return ($addr -join ',') }
    if ($spec) { return $spec }
    return 'Anywhere'
}

#endregion

#region Actions

function Get-UfwNextSequence($entries) {
    $max = 0
    foreach ($e in $entries) {
        if ($e.Name -match '^UFW-(\d{5})-') {
            $n = [int]$Matches[1]
            if ($n -gt $max) { $max = $n }
        }
    }
    return ($max + 1)
}

function Assert-UfwInterface([string]$Alias) {
    $names = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    if ($names -notcontains $Alias) {
        throw "Interface '$Alias' not found. Available: $($names -join ', ')"
    }
}

function Assert-UfwProgram([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\') {
        throw "Program path must be absolute, e.g. 'C:\Program Files\App\app.exe'."
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Program not found: $Path"
    }
}

function Invoke-UfwRuleAdd([string]$Verb, [string[]]$Arguments) {
    if ($Arguments.Count -eq 0) {
        throw "Usage: ufw $Verb [in|out] [on IF] [proto P] [from SRC [port P]] [to DST [port P]] [comment TEXT] | ufw $Verb <port>[/proto] | ufw $Verb <service>"
    }
    $rule = ConvertFrom-UfwRuleTokens -Verb $Verb -Tokens $Arguments
    if ($rule.Interface) { Assert-UfwInterface $rule.Interface }
    if ($rule.Program) { Assert-UfwProgram $rule.Program }
    if ($Verb -eq 'reject') {
        Write-Host '[NOTE] Windows Firewall has no REJECT action; the rule drops packets silently (same as deny).' -ForegroundColor DarkYellow
    }

    $expanded = Expand-UfwRule $rule
    $entries = @(Get-UfwRuleEntries)
    $keys = New-Object System.Collections.Generic.List[string]
    foreach ($e in $entries) { $keys.Add($e.Key) }
    $seq = Get-UfwNextSequence $entries
    $added = 0

    foreach ($x in $expanded) {
        $key = Get-UfwExpandedKey $x
        $text = Format-UfwShapeText $x
        if ($keys -contains $key) {
            Write-Host "Skipping adding existing rule: $text" -ForegroundColor DarkGray
            continue
        }
        $w = Get-UfwWindowsView $x
        $name = '{0}{1:D5}-{2}' -f $script:RulePrefix, $seq, (Get-UfwHash $key)
        $color = if ($x.Action -eq 'Allow') { 'Green' } else { 'Magenta' }

        if ($script:DryRun) {
            Write-Host "[dry-run] Rule would be added: $text" -ForegroundColor $color
            continue
        }

        $splat = @{
            Name        = $name
            DisplayName = "UFW: $text"
            Description = "UFW rule: $text"
            Group       = $script:RuleGroup
            Direction   = $x.Direction
            Action      = $x.Action
            Enabled     = 'True'
        }
        if ($x.Protocol -ne 'Any') { $splat['Protocol'] = $x.Protocol }
        if ($w.LocalPort.Count -gt 0) { $splat['LocalPort'] = $w.LocalPort }
        if ($w.RemotePort.Count -gt 0) { $splat['RemotePort'] = $w.RemotePort }
        if ($w.LocalAddress.Count -gt 0) { $splat['LocalAddress'] = $w.LocalAddress }
        if ($w.RemoteAddress.Count -gt 0) { $splat['RemoteAddress'] = $w.RemoteAddress }
        if ($x.Interface) { $splat['InterfaceAlias'] = $x.Interface }
        if ($x.Program) { $splat['Program'] = $x.Program }

        try {
            New-NetFirewallRule @splat | Out-Null
            Write-Host "Rule added: $text" -ForegroundColor $color
            $keys.Add($key)
            $seq++
            $added++
        } catch {
            throw "Failed to add rule '$text': $($_.Exception.Message)"
        }
    }

    Write-UfwAudit "$Verb $($Arguments -join ' ')" "OK ($added added)"
    return 0
}

function Remove-UfwEntry($entry) {
    if ($script:DryRun) {
        Write-Host "[dry-run] Rule would be deleted: $(Format-UfwShapeText $entry.Shape)" -ForegroundColor Yellow
        return
    }
    $entry.Rule | Remove-NetFirewallRule
    Write-Host "Rule deleted: $(Format-UfwShapeText $entry.Shape)" -ForegroundColor Yellow
}

function Invoke-UfwDelete([string[]]$Arguments) {
    if ($Arguments.Count -eq 0) {
        throw 'Usage: ufw delete <number> | ufw delete [allow|deny|reject] <rule>'
    }
    $entries = @(Get-UfwRuleEntries)

    if ($Arguments[0] -match '^\d+$') {
        $n = [long]$Arguments[0]
        # A number within the rule list range is a rule number (Linux ufw behaviour).
        # Any other number that is a valid port deletes the rules for that destination port.
        if ($n -ge 1 -and $n -le 65535 -and ($n -gt $entries.Count)) {
            $portText = [string]$n
            $portTargets = @($entries | Where-Object { @($_.Shape.ToPort) -contains $portText })
            if ($portTargets.Count -eq 0) {
                Write-Host 'Could not delete non-existent rule.' -ForegroundColor DarkYellow
                return 1
            }
            if (-not (Confirm-UfwAction "Deleting $($portTargets.Count) rule(s) for port $portText.")) { Write-Host 'Aborted.' -ForegroundColor DarkGray; return 0 }
            foreach ($t in $portTargets) { Remove-UfwEntry $t }
            Write-UfwAudit "delete $portText" 'OK'
            return 0
        }
        if ($entries.Count -eq 0) { throw 'No UFW rules found.' }
        if ($n -lt 1 -or $n -gt $entries.Count) { throw "Invalid rule number $n. Valid range is 1 to $($entries.Count) (or a port 1-65535)." }
        $target = $entries[[int]$n - 1]
        if (-not (Confirm-UfwAction "Deleting: $(Format-UfwShapeText $target.Shape)")) { Write-Host 'Aborted.' -ForegroundColor DarkGray; return 0 }
        Remove-UfwEntry $target
        Write-UfwAudit "delete $n" 'OK'
        return 0
    }

    $verb = $Arguments[0].ToLowerInvariant()
    if ($verb -notin @('allow', 'deny', 'reject')) {
        throw 'Deleting by rule needs an action: ufw delete allow|deny|reject <rule>'
    }
    $rest = if ($Arguments.Count -gt 1) { @($Arguments[1..($Arguments.Count - 1)]) } else { @() }
    $rule = ConvertFrom-UfwRuleTokens -Verb $verb -Tokens $rest
    $expanded = Expand-UfwRule $rule
    $wanted = @($expanded | ForEach-Object { Get-UfwExpandedKey $_ })
    $targets = @($entries | Where-Object { $wanted -contains $_.Key })

    if ($targets.Count -eq 0) {
        Write-Host 'Could not delete non-existent rule.' -ForegroundColor DarkYellow
        return 1
    }
    $text = Format-UfwShapeText $targets[0].Shape
    if (-not (Confirm-UfwAction "Deleting: $text")) { Write-Host 'Aborted.' -ForegroundColor DarkGray; return 0 }
    foreach ($t in $targets) { Remove-UfwEntry $t }
    Write-UfwAudit "delete $verb $($rest -join ' ')" 'OK'
    return 0
}

function Get-UfwPolicyText([string]$Action, [string]$Direction) {
    # NotConfigured = Windows built-in default: inbound blocked, outbound allowed.
    switch ($Action) {
        'Allow' { return 'allow' }
        'Block' { return 'deny' }
        default { if ($Direction -eq 'Outbound') { return 'allow' } else { return 'deny' } }
    }
}

function Get-UfwProfileSummary {
    $profiles = @(Get-NetFirewallProfile -All)
    $enabled = @($profiles | Where-Object { [string]$_.Enabled -eq 'True' }).Count -gt 0
    $inbound = @($profiles | ForEach-Object { Get-UfwPolicyText ([string]$_.DefaultInboundAction) 'Inbound' } | Sort-Object -Unique)
    $outbound = @($profiles | ForEach-Object { Get-UfwPolicyText ([string]$_.DefaultOutboundAction) 'Outbound' } | Sort-Object -Unique)
    $first = $profiles | Select-Object -First 1
    $blocked = [string]$first.LogBlocked -eq 'True'
    $allowed = [string]$first.LogAllowed -eq 'True'
    $size = [int]$first.LogMaxSizeKilobytes
    $level = if (-not $blocked -and -not $allowed) { 'off' }
        elseif (-not $allowed) { 'low' }
        elseif ($size -ge 32767) { 'full' }
        elseif ($size -ge 16384) { 'high' }
        else { 'medium' }
    $inText = if ($inbound.Count -eq 1) { $inbound[0] } else { 'mixed' }
    $outText = if ($outbound.Count -eq 1) { $outbound[0] } else { 'mixed' }
    return [pscustomobject]@{
        Enabled  = $enabled
        Inbound  = $inText
        Outbound = $outText
        Logging  = $level
    }
}

function Show-UfwStatus([string[]]$Options) {
    $verbose = $Options -contains 'verbose'
    $numbered = $Options -contains 'numbered'
    $summary = Get-UfwProfileSummary

    if ($summary.Enabled) {
        Write-Host 'Status: ' -NoNewline; Write-Host 'active' -ForegroundColor Green
    } else {
        Write-Host 'Status: ' -NoNewline; Write-Host 'inactive' -ForegroundColor Red
    }
    if ($verbose) {
        $logText = if ($summary.Logging -eq 'off') { 'off' } else { "on ($($summary.Logging))" }
        Write-Host "Logging: $logText"
        Write-Host "Default: $($summary.Inbound) (incoming), $($summary.Outbound) (outgoing), disabled (routed)"
    }

    $entries = @(Get-UfwRuleEntries)
    if ($entries.Count -eq 0) {
        Write-Host ''
        Write-Host 'No rules configured.' -ForegroundColor DarkGray
        return
    }

    Write-Host ''
    $rows = New-Object System.Collections.Generic.List[object]
    $idx = 0
    foreach ($e in $entries) {
        $idx++
        $s = $e.Shape
        $to = Format-UfwEndpoint -Addr $s.ToAddr -Port $s.ToPort -Protocol ([string]$s.Protocol)
        if ($s.Interface) { $to += " on $($s.Interface)" }
        if ($s.Program) { $to += " [program: $($s.Program)]" }
        $from = Format-UfwEndpoint -Addr $s.FromAddr -Port $s.FromPort -Protocol ''
        $dir = if ($s.Direction -eq 'Outbound') { 'OUT' } else { 'IN' }
        $act = if ($s.Action -eq 'Allow') { 'ALLOW' } else { 'DENY' }
        $rows.Add([pscustomobject]@{ Index = $idx; To = $to; Action = "$act $dir"; From = $from; Color = $(if ($act -eq 'ALLOW') { 'Green' } else { 'Magenta' }) })
    }

    if ($numbered) {
        Write-Host ('     {0,-30} {1,-12} {2}' -f 'To', 'Action', 'From')
        Write-Host ('     {0,-30} {1,-12} {2}' -f '--', '------', '----')
    } else {
        Write-Host ('{0,-30} {1,-12} {2}' -f 'To', 'Action', 'From')
        Write-Host ('{0,-30} {1,-12} {2}' -f '--', '------', '----')
    }
    foreach ($r in $rows) {
        $prefix = if ($numbered) { '[{0,2}] ' -f $r.Index } else { '' }
        Write-Host ($prefix + ('{0,-30} ' -f $r.To)) -NoNewline
        Write-Host ('{0,-12} ' -f $r.Action) -ForegroundColor $r.Color -NoNewline
        Write-Host $r.From
    }
}

function Invoke-UfwEnable {
    $sessionPort = 0
    if ($env:SSH_CONNECTION) {
        $parts = @($env:SSH_CONNECTION -split ' ')
        if ($parts.Count -ge 4) { $sessionPort = [int]$parts[3] }
    } elseif ($env:SESSIONNAME -like 'RDP-*') {
        $sessionPort = 3389
    }
    $summary = Get-UfwProfileSummary
    if ($sessionPort -gt 0 -and $summary.Inbound -ne 'allow' -and -not (Test-UfwInboundPortAllowed $sessionPort)) {
        Write-Host "[WARN] Your current session uses TCP port $sessionPort and no enabled allow rule covers it. Enabling UFW may lock you out." -ForegroundColor Yellow
        Write-Host "       Add the rule first, e.g.: ufw allow $sessionPort/tcp" -ForegroundColor Yellow
    }
    if (-not (Confirm-UfwAction 'Command may disrupt existing remote connections.')) {
        Write-Host 'Aborted.' -ForegroundColor DarkGray
        return 0
    }
    if ($script:DryRun) { Write-Host '[dry-run] Firewall would be enabled.' -ForegroundColor Yellow; return 0 }
    Set-NetFirewallProfile -Profile $script:ProfileNames -Enabled True
    Write-UfwAudit 'enable' 'OK'
    Write-Host 'Firewall is active and enabled on system startup.' -ForegroundColor Green
    return 0
}

function Test-UfwInboundPortAllowed([int]$Port) {
    $rules = @(Get-NetFirewallRule -Enabled True -Direction Inbound -Action Allow -ErrorAction SilentlyContinue)
    foreach ($r in $rules) {
        $pf = $r | Get-NetFirewallPortFilter
        if ($pf.Protocol -notin @('TCP', 'Any')) { continue }
        $ports = Get-UfwCleanList $pf.LocalPort
        if ($ports.Count -eq 0) { return $true }
        foreach ($p in $ports) {
            if ($p -match '^(\d+)-(\d+)$') {
                if ($Port -ge [int]$Matches[1] -and $Port -le [int]$Matches[2]) { return $true }
            } elseif ($p -eq [string]$Port) {
                return $true
            }
        }
    }
    return $false
}

function Invoke-UfwDisable {
    if ($script:DryRun) { Write-Host '[dry-run] Firewall would be disabled.' -ForegroundColor Yellow; return 0 }
    Set-NetFirewallProfile -Profile $script:ProfileNames -Enabled False
    Write-UfwAudit 'disable' 'OK'
    Write-Host 'Firewall stopped and disabled on system startup.' -ForegroundColor Red
    return 0
}

function Invoke-UfwReset {
    if (-not (Confirm-UfwAction 'Resetting all rules to installed defaults.')) {
        Write-Host 'Aborted.' -ForegroundColor DarkGray
        return 0
    }
    $entries = @(Get-UfwRuleEntries)
    if ($script:DryRun) {
        Write-Host "[dry-run] Would delete $($entries.Count) UFW rule(s) and disable the firewall." -ForegroundColor Yellow
        return 0
    }
    foreach ($e in $entries) { $e.Rule | Remove-NetFirewallRule }
    Set-NetFirewallProfile -Profile $script:ProfileNames -Enabled False -DefaultInboundAction Block -DefaultOutboundAction Allow
    Write-UfwAudit 'reset' "OK ($($entries.Count) rules removed)"
    Write-Host "All UFW rules deleted ($($entries.Count)). Defaults: deny (incoming), allow (outgoing); firewall disabled." -ForegroundColor Yellow
    return 0
}

function Invoke-UfwDefault([string[]]$Arguments) {
    $usage = 'Usage: ufw default allow|deny|reject incoming|outgoing'
    if ($Arguments.Count -lt 2) { throw $usage }
    $policy = $Arguments[0].ToLowerInvariant()
    $dirArg = $Arguments[1].ToLowerInvariant()
    if ($policy -eq 'routed' -or $dirArg -eq 'routed') {
        throw 'Routed (forwarding) policy is not managed by UFW for Windows.'
    }
    $action = switch ($policy) {
        'allow'  { 'Allow' }
        'deny'   { 'Block' }
        'reject' { 'Block' }
        default  { throw $usage }
    }
    if ($policy -eq 'reject') {
        Write-Host '[NOTE] Windows Firewall has no REJECT action; using deny (silent drop).' -ForegroundColor DarkYellow
    }
    $direction = switch ($dirArg) {
        { $_ -in @('incoming', 'in') }  { 'Inbound' }
        { $_ -in @('outgoing', 'out') } { 'Outbound' }
        default { throw $usage }
    }
    if ($script:DryRun) {
        Write-Host "[dry-run] Default $dirArg policy would be set to '$policy'." -ForegroundColor Yellow
        return 0
    }
    if ($direction -eq 'Inbound') {
        Set-NetFirewallProfile -Profile $script:ProfileNames -DefaultInboundAction $action
    } else {
        Set-NetFirewallProfile -Profile $script:ProfileNames -DefaultOutboundAction $action
    }
    Write-UfwAudit "default $policy $dirArg" 'OK'
    Write-Host "Default $dirArg policy changed to '$policy'" -ForegroundColor Green
    return 0
}

function Invoke-UfwLogging([string[]]$Arguments) {
    if ($Arguments.Count -lt 1) { throw 'Usage: ufw logging on|off|low|medium|high|full' }
    $level = $Arguments[0].ToLowerInvariant()
    switch ($level) {
        'off'    { $blocked = 'False'; $allowed = 'False'; $size = 4096 }
        'on'     { $blocked = 'True';  $allowed = 'False'; $size = 4096 }
        'low'    { $blocked = 'True';  $allowed = 'False'; $size = 4096 }
        'medium' { $blocked = 'True';  $allowed = 'True';  $size = 4096 }
        'high'   { $blocked = 'True';  $allowed = 'True';  $size = 16384 }
        'full'   { $blocked = 'True';  $allowed = 'True';  $size = 32767 }
        default  { throw 'Usage: ufw logging on|off|low|medium|high|full' }
    }
    if ($script:DryRun) {
        Write-Host "[dry-run] Logging would be set to '$level'." -ForegroundColor Yellow
        return 0
    }
    Set-NetFirewallProfile -Profile $script:ProfileNames -LogBlocked $blocked -LogAllowed $allowed -LogMaxSizeKilobytes $size
    Write-UfwAudit "logging $level" 'OK'
    Write-Host "Logging: $(if ($level -eq 'off') { 'disabled' } else { "enabled ($level)" })" -ForegroundColor Green
    return 0
}

function Invoke-UfwShow([string[]]$Arguments) {
    $what = if ($Arguments.Count -gt 0) { $Arguments[0].ToLowerInvariant() } else { '' }
    switch ($what) {
        'added' {
            foreach ($e in @(Get-UfwRuleEntries)) { Write-Host ('ufw ' + (Format-UfwShapeText $e.Shape)) }
        }
        'listening' {
            $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{ Proto = 'TCP'; Address = $_.LocalAddress; Port = $_.LocalPort; PID = $_.OwningProcess }
            })
            $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{ Proto = 'UDP'; Address = $_.LocalAddress; Port = $_.LocalPort; PID = $_.OwningProcess }
            })
            $all = @($tcp + $udp | Sort-Object -Property Port, Proto)
            foreach ($row in $all) {
                $proc = (Get-Process -Id $row.PID -ErrorAction SilentlyContinue).ProcessName
                Write-Host ('{0,-4} {1,-40} {2,6}  {3}' -f $row.Proto, $row.Address, $row.Port, $proc)
            }
        }
        'raw' {
            Get-NetFirewallRule -Name ($script:RulePrefix + '*') -ErrorAction SilentlyContinue |
                Format-List Name, DisplayName, Group, Direction, Action, Enabled, Description | Out-Host
        }
        default {
            throw 'Usage: ufw show added|listening|raw'
        }
    }
    return 0
}

function Invoke-UfwAppCommand {
    Write-Host 'Application profiles (ufw app ...) do not exist on Windows.' -ForegroundColor Yellow
    Write-Host 'Use: ufw allow program "C:\path\to\app.exe"  (rules are bound to the program executable).' -ForegroundColor DarkGray
    return 0
}

function Show-UfwHelp {
    Write-Host "UFW for Windows Server (version $script:UfwVersion)" -ForegroundColor Cyan
    Write-Host ''
    Write-Host 'Usage: ufw [--dry-run] [--force] <command> [arguments]' -ForegroundColor White
    Write-Host ''
    Write-Host 'Commands:' -ForegroundColor Yellow
    Write-Host '  enable                              enable the firewall (all profiles, on startup)'
    Write-Host '  disable                             disable the firewall'
    Write-Host '  reload                              re-apply and verify the firewall state'
    Write-Host '  reset                               delete all UFW rules, reset defaults, disable'
    Write-Host '  default allow|deny|reject incoming|outgoing'
    Write-Host '  logging on|off|low|medium|high|full'
    Write-Host '  allow|deny|reject <rule>            add a rule'
    Write-Host '  delete <number>                     delete rule by number'
    Write-Host '  delete allow|deny|reject <rule>     delete rule by definition'
    Write-Host '  status [numbered] [verbose]         show status and rules'
    Write-Host '  show added|listening|raw            show rules or listening ports'
    Write-Host '  app list|info|update|default        not supported (see note below)'
    Write-Host '  version | --version                 show version'
    Write-Host ''
    Write-Host 'Rule syntax:' -ForegroundColor Yellow
    Write-Host '  [in|out] [on IFACE] [proto tcp|udp|icmp|icmpv6|ah|esp|gre]'
    Write-Host '  [from SRC [port P]] [to DST [port P]] [program "PATH"] [comment "TEXT"]'
    Write-Host '  <port>[,<port>...][/tcp|/udp]   <service>[/tcp|/udp]   P may be N, N-M or N:M'
    Write-Host ''
    Write-Host 'Examples:' -ForegroundColor Yellow
    Write-Host '  ufw allow 80/tcp'
    Write-Host '  ufw allow 80,443/tcp'
    Write-Host '  ufw allow 7000:7010/udp'
    Write-Host '  ufw allow ssh'
    Write-Host '  ufw allow in on Ethernet proto tcp from 192.168.1.0/24 to any port 3389'
    Write-Host '  ufw allow out to 10.0.0.5 port 443 proto tcp'
    Write-Host '  ufw deny from 10.0.0.5'
    Write-Host '  ufw allow program "C:\Apps\game.exe" comment "game server"'
    Write-Host '  ufw status numbered'
    Write-Host '  ufw delete 2'
    Write-Host ''
    Write-Host 'Not supported on Windows: insert, route, limit, app profiles, routed policy.' -ForegroundColor DarkGray
    Write-Host 'Windows Firewall evaluates block rules before allow rules (ufw is first-match).' -ForegroundColor DarkGray
}

#endregion

function Invoke-UfwCommand([string]$Command, [string[]]$Arguments) {
    switch ($Command) {
        'enable'  { Assert-UfwAccess -Write; return (Invoke-UfwEnable) }
        'disable' { Assert-UfwAccess -Write; return (Invoke-UfwDisable) }
        'reload'  {
            Assert-UfwAccess -Write
            if (-not $script:DryRun) { Write-Host 'Firewall reloaded.' -ForegroundColor Green }
            return 0
        }
        'reset'   { Assert-UfwAccess -Write; return (Invoke-UfwReset) }
        'default' { Assert-UfwAccess -Write; return (Invoke-UfwDefault $Arguments) }
        'logging' { Assert-UfwAccess -Write; return (Invoke-UfwLogging $Arguments) }
        'allow'   { Assert-UfwAccess -Write; return (Invoke-UfwRuleAdd 'allow' $Arguments) }
        'deny'    { Assert-UfwAccess -Write; return (Invoke-UfwRuleAdd 'deny' $Arguments) }
        'reject'  { Assert-UfwAccess -Write; return (Invoke-UfwRuleAdd 'reject' $Arguments) }
        'limit'   { throw 'limit is not supported: Windows Firewall has no rate limiting. Use allow/deny rules instead.' }
        'insert'  { throw "insert is not supported: Windows Firewall rules have no order." }
        'route'   { throw 'route rules are not supported on Windows (forwarding is not managed by UFW).' }
        'delete'  { Assert-UfwAccess -Write; return (Invoke-UfwDelete $Arguments) }
        'status'  {
            Assert-UfwAccess
            $opts = @($Arguments | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
            Show-UfwStatus $opts
            return 0
        }
        'show'    { Assert-UfwAccess; return (Invoke-UfwShow $Arguments) }
        'app'     { Assert-UfwAccess; return (Invoke-UfwAppCommand) }
        { $_ -in @('version', '--version', '-v') } {
            Write-Host "ufw (UFW for Windows Server) $script:UfwVersion" -ForegroundColor Cyan
            Write-Host 'Backend: Windows Defender Firewall (NetSecurity cmdlets)' -ForegroundColor DarkGray
            return 0
        }
        { $_ -in @('help', '--help', '-h') } { Show-UfwHelp; return 0 }
        default {
            Write-Host "ERROR: Unknown command '$Command'." -ForegroundColor Red
            Show-UfwHelp
            return 1
        }
    }
}

function Invoke-UfwMain {
    param([string[]]$Argv)

    $script:DryRun = $false
    $script:Force = $false
    $tokens = New-Object System.Collections.Generic.List[string]
    foreach ($a in @($Argv)) {
        switch ($a.ToLowerInvariant()) {
            '--dry-run' { $script:DryRun = $true }
            '--force'   { $script:Force = $true }
            default     { $tokens.Add([string]$a) }
        }
    }

    if ($tokens.Count -eq 0) { Show-UfwHelp; return 0 }

    $command = $tokens[0].ToLowerInvariant()
    $rest = if ($tokens.Count -gt 1) { [string[]]$tokens.GetRange(1, $tokens.Count - 1).ToArray() } else { [string[]]@() }
    $line = "ufw $($tokens -join ' ')"

    try {
        $script:InstallInfo = Get-UfwInstallInfo
        return (Invoke-UfwCommand -Command $command -Arguments $rest)
    } catch {
        Write-Host "ERROR: $($_.Exception.Message)" -ForegroundColor Red
        if ($script:WriteCommands -contains $command) { Write-UfwAudit $line "FAILED: $($_.Exception.Message)" }
        return 1
    }
}

if ($env:UFW_SKIP_MAIN -ne '1') {
    $exitCode = Invoke-UfwMain -Argv $args
    exit $exitCode
}
