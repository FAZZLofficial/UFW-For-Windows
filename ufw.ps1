#Requires -Version 5.1
<#
    UFW for Windows
    Linux UFW compatible command line front end for Windows Defender Firewall.
    Copyright (c) 2026 FAZZL - GPLv3 (see LICENSE)

    Rules are created with the rule name prefix "UFW-" and the rule group "UFW".
    The file must be saved as ASCII/UTF-8 without non-ASCII characters (Windows PowerShell 5.1 safe).
#>

$ErrorActionPreference = 'Stop'

$script:AppRoot      = $PSScriptRoot
$script:UfwVersion   = (Get-Content -LiteralPath (Join-Path $script:AppRoot 'VERSION') -TotalCount 1).Trim()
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

$script:WriteCommands = @('enable', 'disable', 'reload', 'reset', 'default', 'logging', 'allow', 'deny', 'reject', 'delete', 'restore')
$script:CommandNames = @('enable', 'disable', 'reload', 'reset', 'default', 'logging', 'allow', 'deny', 'reject', 'delete',
    'status', 'show', 'app', 'backup', 'restore', 'config', 'completion', 'update', 'version', 'help')
$script:JsonCommands = @('status', 'show', 'version', '--version', '-v', 'update', 'config', 'completion', 'backup', 'restore')

foreach ($module in @('Console', 'Json', 'Settings', 'Update', 'Backup', 'Completion')) {
    . (Join-Path $script:AppRoot "lib\$module.ps1")
}
Set-UfwLanguage 'en'

#region Helpers

function Test-UfwAdmin {
    $principal = New-Object System.Security.Principal.WindowsPrincipal([System.Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-UfwInstallInfo {
    $file = Join-Path $script:AppRoot 'ufw.install.json'
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) {
        # Manual (non-installer) use: behaves like an all-users installation.
        return [pscustomobject]@{ InstallMode = 'AllUsers'; OwnerSid = ''; OwnerName = ''; InstallSource = 'manual' }
    }
    try {
        $data = Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        throw (New-UfwError 'err.metadata' $file)
    }
    $mode = [string]$data.InstallMode
    if ($mode -notin @('AllUsers', 'CurrentUser')) {
        throw (New-UfwError 'err.metadataMode' $mode)
    }
    if ($mode -eq 'CurrentUser' -and [string]::IsNullOrEmpty([string]$data.OwnerSid)) {
        throw (New-UfwError 'err.metadataOwner')
    }
    return [pscustomobject]@{
        InstallMode = $mode
        OwnerSid    = [string]$data.OwnerSid
        OwnerName   = [string]$data.OwnerName
        InstallSource = $(if ([string]$data.InstallSource -eq 'winget') { 'winget' } else { 'setup' })
    }
}

function Get-UfwInstallSource {
    if ($script:InstallInfo -and $script:InstallInfo.InstallSource) { return $script:InstallInfo.InstallSource }
    return 'manual'
}

# Enforces who may use this installation: all-users = any user (writes need admin);
# per-user = only the user that installed it (writes need admin as well).
function Assert-UfwAccess {
    param([switch]$Write)
    $identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
    $info = $script:InstallInfo
    if ($info.InstallMode -eq 'CurrentUser' -and $identity.User.Value -ne $info.OwnerSid) {
        throw (New-UfwError 'err.privateInstall' $info.OwnerName $identity.Name)
    }
    if ($Write -and -not $script:DryRun -and -not (Test-UfwAdmin)) {
        throw (New-UfwError 'err.adminRequired')
    }
}

function Get-UfwStateDir {
    if ($script:InstallInfo.InstallMode -eq 'CurrentUser') {
        return (Join-Path $env:LOCALAPPDATA 'UFW-Windows')
    }
    return (Join-Path $env:ProgramData 'UFW-Windows')
}

$script:ProtectedSddl = 'O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'

function Get-UfwSharedStateDir { return (Join-Path $env:ProgramData 'UFW-Windows') }

function Test-UfwTrustedSecurity($Security) {
    $trusted = @('S-1-5-18', 'S-1-5-32-544')
    $sidType = [System.Security.Principal.SecurityIdentifier]
    if ($Security.GetOwner($sidType).Value -notin $trusted -or -not $Security.AreAccessRulesProtected) { return $false }
    foreach ($rule in $Security.GetAccessRules($true, $true, $sidType)) {
        if ($rule.AccessControlType -eq 'Allow' -and $rule.IdentityReference.Value -notin $trusted -and
            (([int]$rule.FileSystemRights) -band (-bnot 0x1200A9))) { return $false }
    }
    return $true
}

function Test-UfwTrustedDir([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue
    if (-not $item -or -not $item.PSIsContainer -or ($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint)) { return $false }
    return (Test-UfwTrustedSecurity (Get-Acl -LiteralPath $Path))
}

function New-UfwDirectorySecurity([string]$Sddl) {
    $security = New-Object System.Security.AccessControl.DirectorySecurity
    $security.SetSecurityDescriptorSddlForm($Sddl)
    return $security
}

function New-UfwDirectory([string]$Path, $Security) {
    if ($PSVersionTable.PSEdition -eq 'Core') {
        [System.IO.FileSystemAclExtensions]::Create([System.IO.DirectoryInfo]::new($Path), $Security)
    } else {
        [void][System.IO.Directory]::CreateDirectory($Path, $Security)
    }
}

function Initialize-UfwSharedDir {
    $dir = Get-UfwSharedStateDir
    if (Test-UfwTrustedDir $dir) { return $dir }
    if (Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue) {
        try { [System.IO.Directory]::Move($dir, "$dir.untrusted-$([guid]::NewGuid().ToString('N'))") }
        catch { throw (New-UfwError 'err.stateDir' $dir) }
    }
    New-UfwDirectory $dir (New-UfwDirectorySecurity $script:ProtectedSddl)
    if (-not (Test-UfwTrustedDir $dir)) { throw (New-UfwError 'err.stateDir' $dir) }
    return $dir
}

function Initialize-UfwStateDir {
    $dir = Get-UfwStateDir
    if ($dir -ne (Get-UfwSharedStateDir)) {
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        return $true
    }
    if (-not (Test-UfwAdmin)) { return $false }
    [void](Initialize-UfwSharedDir)
    return $true
}

function Write-UfwAudit([string]$Action, [string]$Result) {
    if ($script:DryRun) { return }
    try {
        if (-not (Initialize-UfwStateDir)) { return }
        $dir = Join-Path (Get-UfwStateDir) 'logs'
        if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
        $line = '{0:yyyy-MM-dd HH:mm:ss} | {1} | {2} | {3}' -f (Get-Date), ([System.Security.Principal.WindowsIdentity]::GetCurrent().Name), $Action, $Result
        Add-Content -LiteralPath (Join-Path $dir 'ufw-audit.log') -Value $line -Encoding UTF8
    } catch {
        Write-UfwWarning (Get-UfwText 'warn.auditLog' $_.Exception.Message)
    }
}

function Confirm-UfwAction([string]$Prompt) {
    if ($script:Force -or $script:DryRun) { return $true }
    if ([Console]::IsInputRedirected) {
        throw (New-UfwError 'err.confirmRequired')
    }
    $answer = Read-Host "$Prompt $(Get-UfwText 'confirm.suffix')"
    return ($answer -match '^(y|yes|j|ja)$')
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
        if (-not $part) { throw (New-UfwError 'err.portEmpty' $Text) }
        if ($script:Services.ContainsKey($part)) {
            $svc = $script:Services[$part]
            $ports.Add([string]$svc.Port)
            [void]$suggested.Add([string]$svc.Proto)
        } elseif ($part -match '^\d+$') {
            $n = [long]$part
            if ($n -lt 1 -or $n -gt 65535) { throw (New-UfwError 'err.portRange' $part) }
            $ports.Add([string]$n)
        } elseif ($part -match '^(\d+)[-:](\d+)$') {
            $a = [long]$Matches[1]
            $b = [long]$Matches[2]
            if ($a -lt 1 -or $b -gt 65535 -or $a -gt $b) { throw (New-UfwError 'err.portRangeInvalid' $part) }
            $ports.Add("$a-$b")
        } else {
            throw (New-UfwError 'err.portName' $part)
        }
    }
    $proto = ''
    if ($suggested.Count -gt 1) {
        throw (New-UfwError 'err.mixedServices' $Text)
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
    throw (New-UfwError 'err.protocol' $Text)
}

function ConvertTo-UfwAddressList([string]$Text) {
    $items = @($Text -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    if ($items.Count -eq 0) { throw (New-UfwError 'err.addressEmpty') }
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
            if (-not [System.Net.IPAddress]::TryParse($addr, [ref]$ip)) { throw (New-UfwError 'err.network_address' $item) }
            $max = if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { 128 } else { 32 }
            if ($prefix -lt 0 -or $prefix -gt $max) { throw (New-UfwError 'err.prefix' $item) }
        } elseif ($item -match '^([^-]+)-([^-]+)$') {
            $ip1 = $null; $ip2 = $null
            if (-not ([System.Net.IPAddress]::TryParse($Matches[1], [ref]$ip1) -and [System.Net.IPAddress]::TryParse($Matches[2], [ref]$ip2))) {
                throw (New-UfwError 'err.addressRange' $item)
            }
        } elseif (-not [System.Net.IPAddress]::TryParse($item, [ref]$ip)) {
            throw (New-UfwError 'err.address' $item)
        }
        $out += $item
    }
    return ,@($out)
}

function ConvertTo-UfwCidr([string]$Text) {
    if ($Text -notmatch '^([^/]+)/(.+)$') { return $Text }
    $address = $Matches[1]
    $suffix = $Matches[2]
    $ip = $null
    if (-not [System.Net.IPAddress]::TryParse($address, [ref]$ip)) { return $Text }
    if ($suffix -match '^\d+\.\d+\.\d+\.\d+$') {
        $mask = $null
        if (-not [System.Net.IPAddress]::TryParse($suffix, [ref]$mask)) { return $Text }
        $bits = -join ($mask.GetAddressBytes() | ForEach-Object { [Convert]::ToString($_, 2).PadLeft(8, '0') })
        if ($bits -notmatch '^1*0*$') { return $Text }
        $suffix = [string]($bits.TrimEnd('0').Length)
    }
    $max = if ($ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) { '128' } else { '32' }
    if ($suffix -eq $max) { return $address }
    return "$address/$suffix"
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
            throw (New-UfwError 'err.insert')
        } elseif ($low -in @('in', 'incoming')) {
            $rule.Direction = 'Inbound'; $i++
        } elseif ($low -in @('out', 'outgoing')) {
            $rule.Direction = 'Outbound'; $i++
        } elseif ($low -eq 'on') {
            if (-not $hasNext) { throw (New-UfwError 'err.missingInterface') }
            $rule.Interface = $next; $i += 2
        } elseif ($low -eq 'proto') {
            if (-not $hasNext) { throw (New-UfwError 'err.missingProtocol') }
            $rule.Protocol = ConvertTo-UfwProtocol $next; $i += 2
        } elseif ($low -eq 'from') {
            if (-not $hasNext) { throw (New-UfwError 'err.missingFrom') }
            $ctx = 'from'
            $rule.FromAddr = @(ConvertTo-UfwAddressList $next); $i += 2
        } elseif ($low -eq 'to') {
            if (-not $hasNext) { throw (New-UfwError 'err.missingTo') }
            $ctx = 'to'
            $rule.ToAddr = @(ConvertTo-UfwAddressList $next); $i += 2
        } elseif ($low -eq 'port') {
            if (-not $hasNext) { throw (New-UfwError 'err.missingPort') }
            $spec = ConvertTo-UfwPortSpec $next
            if ($ctx -eq 'from') { $rule.FromPort = @($rule.FromPort) + $spec.Ports }
            else { $rule.ToPort = @($rule.ToPort) + $spec.Ports }
            $i += 2
        } elseif ($low -eq 'program') {
            if (-not $hasNext) { throw (New-UfwError 'err.missingProgram') }
            $rule.Program = Remove-UfwQuotes $next; $i += 2
        } elseif ($low -eq 'app') {
            throw (New-UfwError 'err.appProfile')
        } elseif ($low -eq 'comment') {
            if (-not $hasNext) { throw (New-UfwError 'err.missingComment') }
            $rule.Comment = ConvertTo-UfwComment $next; $i += 2
        } elseif ($low -in @('log', 'log-all')) {
            Write-UfwWarning (Get-UfwText 'warn.ruleLog' $tok)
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
                if ($suffixProto -notin @('TCP', 'UDP')) { throw (New-UfwError 'err.portSuffix' $suffix) }
                $rule.Protocol = $suffixProto
            } elseif (-not $rule.Protocol -and $spec.Suggested) {
                $rule.Protocol = $spec.Suggested
            }
            $rule.ToPort = @($rule.ToPort) + $spec.Ports
            $i++
        } else {
            throw (New-UfwError 'err.unknownToken' $tok)
        }
    }

    if (-not $rule.Direction) { $rule.Direction = 'Inbound' }
    $hasPorts = (@($rule.FromPort).Count + @($rule.ToPort).Count) -gt 0
    if ($hasPorts -and $rule.Protocol -and $rule.Protocol -notin @('TCP', 'UDP')) {
        throw (New-UfwError 'err.portsProtocol')
    }
    if (-not $hasPorts -and -not $rule.Protocol -and @($rule.FromAddr).Count -eq 0 -and @($rule.ToAddr).Count -eq 0 `
        -and -not $rule.Interface -and -not $rule.Program) {
        throw (New-UfwError 'err.incompleteRule')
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
        "la=$(Join-UfwKeyList @($LocalAddress | ForEach-Object { ConvertTo-UfwCidr ([string]$_) }))",
        "lp=$(Join-UfwKeyList $LocalPort)",
        "ra=$(Join-UfwKeyList @($RemoteAddress | ForEach-Object { ConvertTo-UfwCidr ([string]$_) }))",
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
        $localAddr  = @(Get-UfwCleanList $af.LocalAddress | ForEach-Object { ConvertTo-UfwCidr $_ })
        $remoteAddr = @(Get-UfwCleanList $af.RemoteAddress | ForEach-Object { ConvertTo-UfwCidr $_ })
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
            Comment   = $(if ([string]$rule.Description -match "comment '([^']*)'$") { $Matches[1] } else { '' })
        }
        $list.Add([pscustomobject]@{
            Name  = [string]$rule.Name
            Rule  = $rule
            Key   = $key
            Shape = $shape
            Enabled = ([string]$rule.Enabled -ne 'False')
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
        throw (New-UfwError 'err.interface' $Alias ($names -join ', '))
    }
}

function Assert-UfwProgram([string]$Path) {
    if ($Path -notmatch '^[A-Za-z]:\\') {
        throw (New-UfwError 'err.programPath')
    }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw (New-UfwError 'err.programMissing' $Path)
    }
}

function New-UfwFirewallRule {
    param($Rule, [int]$Sequence, [bool]$Enabled = $true)
    $text = Format-UfwShapeText $Rule
    $w = Get-UfwWindowsView $Rule
    $splat = @{
        Name        = '{0}{1:D5}-{2}' -f $script:RulePrefix, $Sequence, (Get-UfwHash (Get-UfwExpandedKey $Rule))
        DisplayName = "UFW: $text"
        Description = "UFW rule: $text"
        Group       = $script:RuleGroup
        Direction   = $Rule.Direction
        Action      = $Rule.Action
        Enabled     = $(if ($Enabled) { 'True' } else { 'False' })
    }
    if ($Rule.Protocol -ne 'Any') { $splat['Protocol'] = $Rule.Protocol }
    if ($w.LocalPort.Count -gt 0) { $splat['LocalPort'] = $w.LocalPort }
    if ($w.RemotePort.Count -gt 0) { $splat['RemotePort'] = $w.RemotePort }
    if ($w.LocalAddress.Count -gt 0) { $splat['LocalAddress'] = $w.LocalAddress }
    if ($w.RemoteAddress.Count -gt 0) { $splat['RemoteAddress'] = $w.RemoteAddress }
    if ($Rule.Interface) { $splat['InterfaceAlias'] = $Rule.Interface }
    if ($Rule.Program) { $splat['Program'] = $Rule.Program }

    try {
        New-NetFirewallRule @splat | Out-Null
    } catch {
        throw (New-UfwError 'err.addFailed' $text $_.Exception.Message)
    }
}

function Invoke-UfwRuleAdd([string]$Verb, [string[]]$Arguments) {
    if ($Arguments.Count -eq 0) { throw (New-UfwError 'err.ruleUsage' $Verb) }
    $rule = ConvertFrom-UfwRuleTokens -Verb $Verb -Tokens $Arguments
    if ($rule.Interface) { Assert-UfwInterface $rule.Interface }
    if ($rule.Program) { Assert-UfwProgram $rule.Program }
    if ($Verb -eq 'reject') { Write-UfwWarning (Get-UfwText 'note.reject') 'NOTE' }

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
            Write-UfwLine "$(Get-UfwText 'rule.skipped'): $text" 'muted'
            continue
        }
        $color = if ($x.Action -eq 'Allow') { 'ok' } else { 'deny' }
        if ($script:DryRun) {
            Write-UfwLine "[dry-run] $(Get-UfwText 'rule.wouldAdd'): $text" $color
            continue
        }
        New-UfwFirewallRule -Rule $x -Sequence $seq
        Write-UfwLine "$(Get-UfwText 'rule.added'): $text" $color
        $keys.Add($key)
        $seq++
        $added++
    }

    Write-UfwAudit "$Verb $($Arguments -join ' ')" "OK ($added added)"
    return 0
}

function Remove-UfwEntry($entry) {
    if ($script:DryRun) {
        Write-UfwLine "[dry-run] $(Get-UfwText 'rule.wouldDelete'): $(Format-UfwShapeText $entry.Shape)" 'warn'
        return
    }
    $entry.Rule | Remove-NetFirewallRule
    Write-UfwLine "$(Get-UfwText 'rule.deleted'): $(Format-UfwShapeText $entry.Shape)" 'warn'
}

function Invoke-UfwDelete([string[]]$Arguments) {
    if ($Arguments.Count -eq 0) {
        throw (New-UfwError 'err.deleteUsage')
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
                Write-UfwLine (Get-UfwText 'rule.notFound') 'warn'
                return 1
            }
            if (-not (Confirm-UfwAction (Get-UfwText 'delete.confirmPort' $portTargets.Count $portText))) { Write-UfwLine (Get-UfwText 'aborted') 'muted'; return 0 }
            if (-not $script:DryRun) { [void](New-UfwAutoBackup) }
            foreach ($t in $portTargets) { Remove-UfwEntry $t }
            Write-UfwAudit "delete $portText" 'OK'
            return 0
        }
        if ($entries.Count -eq 0) { throw (New-UfwError 'err.noRules') }
        if ($n -lt 1 -or $n -gt $entries.Count) { throw (New-UfwError 'err.ruleNumber' $n $entries.Count) }
        $target = $entries[[int]$n - 1]
        if (-not (Confirm-UfwAction (Get-UfwText 'delete.confirm' (Format-UfwShapeText $target.Shape)))) { Write-UfwLine (Get-UfwText 'aborted') 'muted'; return 0 }
        if (-not $script:DryRun) { [void](New-UfwAutoBackup) }
        Remove-UfwEntry $target
        Write-UfwAudit "delete $n" 'OK'
        return 0
    }

    $verb = $Arguments[0].ToLowerInvariant()
    if ($verb -notin @('allow', 'deny', 'reject')) {
        throw (New-UfwError 'err.deleteAction')
    }
    $rest = if ($Arguments.Count -gt 1) { @($Arguments[1..($Arguments.Count - 1)]) } else { @() }
    $rule = ConvertFrom-UfwRuleTokens -Verb $verb -Tokens $rest
    $expanded = Expand-UfwRule $rule
    $wanted = @($expanded | ForEach-Object { Get-UfwExpandedKey $_ })
    $targets = @($entries | Where-Object { $wanted -contains $_.Key })

    if ($targets.Count -eq 0) {
        Write-UfwLine (Get-UfwText 'rule.notFound') 'warn'
        return 1
    }
    $text = Format-UfwShapeText $targets[0].Shape
    if (-not (Confirm-UfwAction (Get-UfwText 'delete.confirm' $text))) { Write-UfwLine (Get-UfwText 'aborted') 'muted'; return 0 }
    if (-not $script:DryRun) { [void](New-UfwAutoBackup) }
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

function Get-UfwStatusData {
    $summary = Get-UfwProfileSummary
    $number = 0
    $rules = @(foreach ($e in @(Get-UfwRuleEntries)) {
        $number++
        $data = ConvertTo-UfwBackupRule $e
        foreach ($field in @('interface', 'program', 'comment')) { if (-not $data[$field]) { $data[$field] = $null } }
        $data.Insert(0, 'number', $number)
        $data['command'] = 'ufw ' + (Format-UfwShapeText $e.Shape)
        $data
    })
    return [ordered]@{
        active   = [bool]$summary.Enabled
        logging  = $summary.Logging
        defaults = [ordered]@{ incoming = $summary.Inbound; outgoing = $summary.Outbound; routed = 'disabled' }
        rules    = $rules
    }
}

function Show-UfwStatus([string[]]$Options) {
    if ($script:Json) {
        Write-UfwJson 'status' (Get-UfwStatusData)
        return
    }
    $verbose = $Options -contains 'verbose'
    $numbered = $Options -contains 'numbered'
    $summary = Get-UfwProfileSummary

    Write-UfwLine "$(Get-UfwText 'status.label'): " -NoNewline
    if ($summary.Enabled) { Write-UfwLine (Get-UfwText 'status.active') 'ok' }
    else { Write-UfwLine (Get-UfwText 'status.inactive') 'err' }
    if ($verbose) {
        $logText = if ($summary.Logging -eq 'off') { 'off' } else { "on ($($summary.Logging))" }
        Write-UfwLine "$(Get-UfwText 'status.logging'): $logText"
        Write-UfwLine (Get-UfwText 'status.defaults' $summary.Inbound $summary.Outbound)
    }

    $entries = @(Get-UfwRuleEntries)
    Write-UfwLine ''
    if ($entries.Count -eq 0) {
        Write-UfwLine (Get-UfwText 'status.noRules') 'muted'
        return
    }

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
        if ($e.Enabled -eq $false) { $from += " ($(Get-UfwText 'status.ruleDisabled'))" }
        $rows.Add([pscustomobject]@{ Index = $idx; To = $to; Action = "$act $dir"; From = $from; Color = $(if ($act -eq 'ALLOW') { 'ok' } else { 'deny' }) })
    }

    $headTo = Get-UfwText 'status.to'
    $headAction = Get-UfwText 'status.action'
    $headFrom = Get-UfwText 'status.from'
    $toWidth = [Math]::Max(26, [int](($rows | ForEach-Object { $_.To.Length } | Measure-Object -Maximum).Maximum) + 2)
    $fromWidth = [Math]::Max($headFrom.Length, [int](($rows | ForEach-Object { $_.From.Length } | Measure-Object -Maximum).Maximum))
    $indent = if ($numbered) { '     ' } else { '' }
    $total = $indent.Length + $toWidth + 13 + $fromWidth

    if ($total -gt (Get-UfwWidth)) {
        # Narrow terminal: two lines per rule instead of wrapped columns.
        foreach ($r in $rows) {
            $prefix = if ($numbered) { '[{0,2}] ' -f $r.Index } else { '' }
            Write-UfwLine ($prefix + $r.To)
            Write-UfwLine "$indent  $($r.Action.PadRight(10))" $r.Color -NoNewline
            Write-UfwLine "$headFrom $($r.From)"
        }
        return
    }

    $format = "{0,-$toWidth} {1,-11} {2}"
    Write-UfwLine ($indent + ($format -f $headTo, $headAction, $headFrom))
    Write-UfwLine ($indent + (Get-UfwRuler ($total - $indent.Length))) 'muted'
    foreach ($r in $rows) {
        $prefix = if ($numbered) { '[{0,2}] ' -f $r.Index } else { '' }
        Write-UfwLine ($prefix + $r.To.PadRight($toWidth) + ' ') -NoNewline
        Write-UfwLine ($r.Action.PadRight(11) + ' ') $r.Color -NoNewline
        Write-UfwLine $r.From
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
        Write-UfwWarning (Get-UfwText 'warn.lockout' $sessionPort)
        Write-UfwLine "       $(Get-UfwText 'warn.lockoutHint' $sessionPort)" 'warn'
    }
    if (-not (Confirm-UfwAction (Get-UfwText 'enable.confirm'))) {
        Write-UfwLine (Get-UfwText 'aborted') 'muted'
        return 0
    }
    if ($script:DryRun) { Write-UfwLine "[dry-run] $(Get-UfwText 'enable.dryRun')" 'warn'; return 0 }
    Set-NetFirewallProfile -Profile $script:ProfileNames -Enabled True
    Write-UfwAudit 'enable' 'OK'
    Write-UfwLine (Get-UfwText 'enable.done') 'ok'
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
    if ($script:DryRun) { Write-UfwLine "[dry-run] $(Get-UfwText 'disable.dryRun')" 'warn'; return 0 }
    Set-NetFirewallProfile -Profile $script:ProfileNames -Enabled False
    Write-UfwAudit 'disable' 'OK'
    Write-UfwLine (Get-UfwText 'disable.done') 'err'
    return 0
}

function Invoke-UfwReset {
    if (-not (Confirm-UfwAction (Get-UfwText 'reset.confirm'))) {
        Write-UfwLine (Get-UfwText 'aborted') 'muted'
        return 0
    }
    $entries = @(Get-UfwRuleEntries)
    if ($script:DryRun) {
        Write-UfwLine "[dry-run] $(Get-UfwText 'reset.dryRun' $entries.Count)" 'warn'
        return 0
    }
    if (-not (New-UfwAutoBackup) -and -not $script:Force) { throw (New-UfwError 'err.backupRequired') }
    foreach ($e in $entries) { $e.Rule | Remove-NetFirewallRule }
    Set-NetFirewallProfile -Profile $script:ProfileNames -Enabled False -DefaultInboundAction Block -DefaultOutboundAction Allow
    Write-UfwAudit 'reset' "OK ($($entries.Count) rules removed)"
    Write-UfwLine (Get-UfwText 'reset.done' $entries.Count) 'warn'
    return 0
}

function Invoke-UfwDefault([string[]]$Arguments) {
    if ($Arguments.Count -lt 2) { throw (New-UfwError 'err.defaultUsage') }
    $policy = $Arguments[0].ToLowerInvariant()
    $dirArg = $Arguments[1].ToLowerInvariant()
    if ($policy -eq 'routed' -or $dirArg -eq 'routed') {
        throw (New-UfwError 'err.routed')
    }
    $action = switch ($policy) {
        'allow'  { 'Allow' }
        'deny'   { 'Block' }
        'reject' { 'Block' }
        default  { throw (New-UfwError 'err.defaultUsage') }
    }
    if ($policy -eq 'reject') {
        Write-UfwWarning (Get-UfwText 'note.rejectDefault') 'NOTE'
    }
    $direction = switch ($dirArg) {
        { $_ -in @('incoming', 'in') }  { 'Inbound' }
        { $_ -in @('outgoing', 'out') } { 'Outbound' }
        default { throw (New-UfwError 'err.defaultUsage') }
    }
    if ($script:DryRun) {
        Write-UfwLine "[dry-run] $(Get-UfwText 'default.dryRun' $dirArg $policy)" 'warn'
        return 0
    }
    if ($direction -eq 'Inbound') {
        Set-NetFirewallProfile -Profile $script:ProfileNames -DefaultInboundAction $action
    } else {
        Set-NetFirewallProfile -Profile $script:ProfileNames -DefaultOutboundAction $action
    }
    Write-UfwAudit "default $policy $dirArg" 'OK'
    Write-UfwLine (Get-UfwText 'default.done' $dirArg $policy) 'ok'
    return 0
}

function Invoke-UfwLogging([string[]]$Arguments) {
    if ($Arguments.Count -lt 1) { throw (New-UfwError 'err.loggingUsage') }
    $level = $Arguments[0].ToLowerInvariant()
    switch ($level) {
        'off'    { $blocked = 'False'; $allowed = 'False'; $size = 4096 }
        'on'     { $blocked = 'True';  $allowed = 'False'; $size = 4096 }
        'low'    { $blocked = 'True';  $allowed = 'False'; $size = 4096 }
        'medium' { $blocked = 'True';  $allowed = 'True';  $size = 4096 }
        'high'   { $blocked = 'True';  $allowed = 'True';  $size = 16384 }
        'full'   { $blocked = 'True';  $allowed = 'True';  $size = 32767 }
        default  { throw (New-UfwError 'err.loggingUsage') }
    }
    if ($script:DryRun) {
        Write-UfwLine "[dry-run] $(Get-UfwText 'logging.dryRun' $level)" 'warn'
        return 0
    }
    Set-NetFirewallProfile -Profile $script:ProfileNames -LogBlocked $blocked -LogAllowed $allowed -LogMaxSizeKilobytes $size
    Write-UfwAudit "logging $level" 'OK'
    if ($level -eq 'off') { Write-UfwLine (Get-UfwText 'logging.off') 'ok' }
    else { Write-UfwLine (Get-UfwText 'logging.on' $level) 'ok' }
    return 0
}

function Invoke-UfwShow([string[]]$Arguments) {
    $what = if ($Arguments.Count -gt 0) { $Arguments[0].ToLowerInvariant() } else { '' }
    switch ($what) {
        'added' {
            $lines = @(Get-UfwRuleEntries | ForEach-Object { 'ufw ' + (Format-UfwShapeText $_.Shape) })
            if ($script:Json) { Write-UfwJson 'show added' ([ordered]@{ commands = $lines }) }
            else { foreach ($line in $lines) { Write-UfwLine $line } }
        }
        'listening' {
            $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{ Proto = 'TCP'; Address = $_.LocalAddress; Port = $_.LocalPort; PID = $_.OwningProcess }
            })
            $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{ Proto = 'UDP'; Address = $_.LocalAddress; Port = $_.LocalPort; PID = $_.OwningProcess }
            })
            $endpoints = @(foreach ($row in @($tcp + $udp | Sort-Object -Property Port, Proto)) {
                [ordered]@{
                    protocol  = $row.Proto.ToLowerInvariant()
                    address   = [string]$row.Address
                    port      = [int]$row.Port
                    processId = [int]$row.PID
                    process   = [string](Get-Process -Id $row.PID -ErrorAction SilentlyContinue).ProcessName
                }
            })
            if ($script:Json) { Write-UfwJson 'show listening' ([ordered]@{ endpoints = $endpoints }) }
            else { foreach ($x in $endpoints) { Write-UfwLine ('{0,-4} {1,-40} {2,6}  {3}' -f $x.protocol.ToUpperInvariant(), $x.address, $x.port, $x.process) } }
        }
        'raw' {
            $rules = @(Get-NetFirewallRule -Name ($script:RulePrefix + '*') -ErrorAction SilentlyContinue)
            if ($script:Json) {
                $data = @(foreach ($r in $rules) {
                    [ordered]@{
                        name = [string]$r.Name; displayName = [string]$r.DisplayName; group = [string]$r.Group
                        direction = [string]$r.Direction; action = [string]$r.Action
                        enabled = ([string]$r.Enabled -eq 'True'); description = [string]$r.Description
                    }
                })
                Write-UfwJson 'show raw' ([ordered]@{ rules = $data })
            } else {
                $rules | Format-List Name, DisplayName, Group, Direction, Action, Enabled, Description | Out-Host
            }
        }
        default {
            throw (New-UfwError 'err.showUsage')
        }
    }
    return 0
}

function Invoke-UfwAppCommand {
    Write-UfwLine (Get-UfwText 'app.unsupported') 'warn'
    Write-UfwLine (Get-UfwText 'app.hint') 'muted'
    return 0
}

function Show-UfwVersion {
    $info = $script:InstallInfo
    if ($script:Json) {
        Write-UfwJson 'version' ([ordered]@{
            version       = $script:UfwVersion
            backend       = 'Windows Defender Firewall'
            installMode   = $info.InstallMode
            installSource = (Get-UfwInstallSource)
            powershell    = $PSVersionTable.PSVersion.ToString()
        })
        return
    }
    Write-UfwLine "ufw (UFW for Windows) $script:UfwVersion"
    Write-UfwLine (Get-UfwText 'version.backend') 'muted'
}

function Write-UfwHelpRows($Rows) {
    $narrow = (Get-UfwWidth) -lt 84
    foreach ($row in $Rows) {
        if ($narrow) {
            Write-UfwLine "  $($row[0])"
            Write-UfwLine "      $(Get-UfwText $row[1])" 'muted'
        } else {
            Write-UfwLine ('  {0,-38}' -f $row[0]) -NoNewline
            Write-UfwLine (Get-UfwText $row[1]) 'muted'
        }
    }
}

function Show-UfwHelp {
    Write-UfwLine "UFW for Windows $script:UfwVersion" 'info'
    Write-UfwLine ''
    Write-UfwLine "$(Get-UfwText 'help.usage'): ufw [options] <command> [arguments]"
    Write-UfwLine ''
    Write-UfwLine (Get-UfwText 'help.firewall')
    Write-UfwHelpRows @(
        @('status [numbered] [verbose]', 'help.status'),
        @('enable | disable | reload', 'help.enable'),
        @('allow|deny|reject <rule>', 'help.add'),
        @('delete <number|port>', 'help.deleteNumber'),
        @('delete allow|deny|reject <rule>', 'help.deleteRule'),
        @('default allow|deny incoming|outgoing', 'help.default'),
        @('logging on|off|low|medium|high|full', 'help.logging'),
        @('show added|listening|raw', 'help.show'),
        @('reset', 'help.reset'))
    Write-UfwLine ''
    Write-UfwLine (Get-UfwText 'help.tool')
    Write-UfwHelpRows @(
        @('backup [file]', 'help.backup'),
        @('restore <file> [--replace]', 'help.restore'),
        @('update [--check]', 'help.update'),
        @('config [list|get|set]', 'help.config'),
        @('completion install|uninstall|status', 'help.completion'),
        @('version | --version', 'help.version'))
    Write-UfwLine ''
    Write-UfwLine (Get-UfwText 'help.options')
    Write-UfwHelpRows @(
        @('--dry-run', 'help.dryRun'),
        @('--force', 'help.force'),
        @('--json', 'help.json'),
        @('--no-color, --ascii', 'help.noColor'),
        @('--lang en|de', 'help.lang'))
    Write-UfwLine ''
    Write-UfwLine (Get-UfwText 'help.syntax')
    Write-UfwLine '  [in|out] [on IFACE] [proto tcp|udp|icmp|icmpv6|ah|esp|gre]'
    Write-UfwLine '  [from SRC [port P]] [to DST [port P]] [program "PATH"] [comment "TEXT"]'
    Write-UfwLine '  <port>[,<port>...][/tcp|/udp]   <service>[/tcp|/udp]   P = N, N-M, N:M'
    Write-UfwLine ''
    Write-UfwLine (Get-UfwText 'help.examples')
    Write-UfwLine '  ufw allow 80,443/tcp'
    Write-UfwLine '  ufw allow ssh'
    Write-UfwLine '  ufw allow in on Ethernet proto tcp from 192.168.1.0/24 to any port 3389'
    Write-UfwLine '  ufw allow out to 10.0.0.5 port 443 proto tcp'
    Write-UfwLine '  ufw deny from 10.0.0.5'
    Write-UfwLine '  ufw allow program "C:\Apps\game.exe" comment "game server"'
    Write-UfwLine '  ufw status numbered'
    Write-UfwLine ''
    Write-UfwLine (Get-UfwText 'help.unsupported') 'muted'
    Write-UfwLine (Get-UfwText 'help.order') 'muted'
}

#endregion

function Invoke-UfwCommand([string]$Command, [string[]]$Arguments) {
    if ($script:Json -and $script:JsonCommands -notcontains $Command) { throw (New-UfwError 'err.jsonUnsupported' $Command) }
    switch ($Command) {
        'enable'  { Assert-UfwAccess -Write; return (Invoke-UfwEnable) }
        'disable' { Assert-UfwAccess -Write; return (Invoke-UfwDisable) }
        'reload'  {
            Assert-UfwAccess -Write
            if (-not $script:DryRun) { Write-UfwLine (Get-UfwText 'reload.done') 'ok' }
            return 0
        }
        'reset'   { Assert-UfwAccess -Write; return (Invoke-UfwReset) }
        'default' { Assert-UfwAccess -Write; return (Invoke-UfwDefault $Arguments) }
        'logging' { Assert-UfwAccess -Write; return (Invoke-UfwLogging $Arguments) }
        'allow'   { Assert-UfwAccess -Write; return (Invoke-UfwRuleAdd 'allow' $Arguments) }
        'deny'    { Assert-UfwAccess -Write; return (Invoke-UfwRuleAdd 'deny' $Arguments) }
        'reject'  { Assert-UfwAccess -Write; return (Invoke-UfwRuleAdd 'reject' $Arguments) }
        'limit'   { throw (New-UfwError 'err.limit') }
        'insert'  { throw (New-UfwError 'err.insert') }
        'route'   { throw (New-UfwError 'err.route') }
        'delete'  { Assert-UfwAccess -Write; return (Invoke-UfwDelete $Arguments) }
        'status'  {
            Assert-UfwAccess
            $opts = @($Arguments | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
            Show-UfwStatus $opts
            return 0
        }
        'show'    { Assert-UfwAccess; return (Invoke-UfwShow $Arguments) }
        'app'     { Assert-UfwAccess; return (Invoke-UfwAppCommand) }
        'backup'  { Assert-UfwAccess; return (Invoke-UfwBackup $Arguments) }
        'restore' {
            if ($script:DryRun) { Assert-UfwAccess } else { Assert-UfwAccess -Write }
            return (Invoke-UfwRestore $Arguments)
        }
        'update'     { Assert-UfwAccess; return (Invoke-UfwUpdate $Arguments) }
        'config'     { return (Invoke-UfwConfig $Arguments) }
        'completion' { return (Invoke-UfwCompletion $Arguments) }
        { $_ -in @('version', '--version', '-v') } { Show-UfwVersion; return 0 }
        { $_ -in @('help', '--help', '-h') } { Show-UfwHelp; return 0 }
        default {
            Write-UfwLine "ERROR: $(Get-UfwText 'err.unknownCommand' $Command)" 'err'
            Show-UfwHelp
            return 1
        }
    }
}

function Invoke-UfwMain {
    param([string[]]$Argv)

    $script:DryRun = $false
    $script:Force = $false
    $script:Json = $false
    $script:Warnings.Clear()
    $noColor = $false
    $ascii = $false
    $lang = ''
    $tokens = New-Object System.Collections.Generic.List[string]
    $argList = @($Argv)
    for ($i = 0; $i -lt $argList.Count; $i++) {
        $a = [string]$argList[$i]
        switch -regex ($a) {
            '^--dry-run$'  { $script:DryRun = $true; break }
            '^--force$'    { $script:Force = $true; break }
            '^--json$'     { $script:Json = $true; break }
            '^--no-color$' { $noColor = $true; break }
            '^--ascii$'    { $ascii = $true; break }
            '^--lang=(.+)$' { $lang = $a.Substring(7); break }
            '^--lang$'     { if ($i + 1 -lt $argList.Count) { $lang = [string]$argList[++$i] }; break }
            default        { $tokens.Add($a) }
        }
    }

    if ($tokens.Count -gt 0 -and $tokens[0] -eq '__refresh-update-cache') { Update-UfwCache; return 0 }
    if ($tokens.Count -gt 0 -and $tokens[0] -eq '__secure-state') {
        $script:InstallInfo = Get-UfwInstallInfo
        if (Initialize-UfwStateDir) { return 0 }
        return 1
    }

    if ($script:Json) { $lang = 'en' }
    elseif (-not $lang) { $lang = if ($env:UFW_LANG) { $env:UFW_LANG } else { (Get-UfwSettings).language } }
    Set-UfwLanguage $lang
    Initialize-UfwConsole $noColor $ascii

    $command = if ($tokens.Count -gt 0) { $tokens[0].ToLowerInvariant() } else { '' }
    $rest = if ($tokens.Count -gt 1) { [string[]]$tokens.GetRange(1, $tokens.Count - 1).ToArray() } else { [string[]]@() }
    $line = "ufw $($tokens -join ' ')"

    try {
        if (-not $command) {
            if ($script:Json) { throw (New-UfwError 'err.jsonUnsupported' 'help') }
            Show-UfwHelp
            return 0
        }
        $script:InstallInfo = Get-UfwInstallInfo
        $code = Invoke-UfwCommand -Command $command -Arguments $rest
        if ($code -eq 0 -and $command -notin @('update', 'completion', 'config')) { Invoke-UfwAutoCheck }
        return $code
    } catch {
        $message = $_.Exception.Message
        if ($script:Json) {
            $errorCode = [string]$_.Exception.Data['UfwCode']
            if (-not $errorCode) { $errorCode = 'internal' }
            $name = if ($command) { $command } else { 'help' }
            Write-UfwJson $name $null ([ordered]@{ code = $errorCode; message = $message })
        } else {
            Write-UfwLine "ERROR: $message" 'err'
        }
        if ($script:WriteCommands -contains $command) { Write-UfwAudit $line "FAILED: $message" }
        return 1
    }
}

if ($env:UFW_SKIP_MAIN -ne '1') {
    $exitCode = Invoke-UfwMain -Argv $args
    exit $exitCode
}
