$script:BackupFormat = 'ufw-for-windows-backup'
$script:BackupFormatVersion = 1
$script:BackupKeep = 20

function ConvertTo-UfwBackupRule($Entry) {
    $s = $Entry.Shape
    $protocol = switch ([string]$s.Protocol) {
        'ICMPv4' { 'icmp' }
        'ICMPv6' { 'icmpv6' }
        ''       { 'any' }
        default  { ([string]$s.Protocol).ToLowerInvariant() }
    }
    return [ordered]@{
        action    = $(if ($s.Action -eq 'Allow') { 'allow' } else { 'deny' })
        direction = $(if ($s.Direction -eq 'Outbound') { 'out' } else { 'in' })
        protocol  = $protocol
        from      = [ordered]@{ addresses = @(Get-UfwCleanList $s.FromAddr); ports = @(Get-UfwCleanList $s.FromPort) }
        to        = [ordered]@{ addresses = @(Get-UfwCleanList $s.ToAddr); ports = @(Get-UfwCleanList $s.ToPort) }
        interface = [string]$s.Interface
        program   = [string]$s.Program
        comment   = [string]$s.Comment
        enabled   = ($Entry.Enabled -ne $false)
    }
}

function New-UfwBackupData {
    $summary = Get-UfwProfileSummary
    return [ordered]@{
        format        = $script:BackupFormat
        formatVersion = $script:BackupFormatVersion
        createdBy     = $script:UfwVersion
        createdAt     = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')
        settings      = [ordered]@{
            enabled  = [bool]$summary.Enabled
            incoming = $summary.Inbound
            outgoing = $summary.Outbound
            logging  = $summary.Logging
        }
        rules         = @(Get-UfwRuleEntries | ForEach-Object { ConvertTo-UfwBackupRule $_ })
    }
}

function Get-UfwBackupDir { return (Join-Path (Get-UfwStateDir) 'backups') }

function Save-UfwBackup([string]$Path) {
    $data = New-UfwBackupData
    Write-UfwTextFile $Path (ConvertTo-Json -InputObject $data -Depth 10)
    return @($data.rules).Count
}

function New-UfwAutoBackup {
    try {
        if (-not (Initialize-UfwStateDir)) { throw (New-UfwError 'err.adminRequired') }
        $dir = Get-UfwBackupDir
        $path = Join-Path $dir ('ufw-auto-{0:yyyyMMdd-HHmmss-fff}.json' -f (Get-Date))
        [void](Save-UfwBackup $path)
        Get-ChildItem -LiteralPath $dir -Filter 'ufw-auto-*.json' | Sort-Object Name -Descending |
            Select-Object -Skip $script:BackupKeep | Remove-Item -Force -ErrorAction SilentlyContinue
        Write-UfwLine (Get-UfwText 'backup.auto' $path) 'muted'
        return $path
    } catch {
        Write-UfwWarning (Get-UfwText 'backup.autoFailed' $_.Exception.Message)
        return ''
    }
}

function Invoke-UfwBackup([string[]]$Arguments) {
    if ($Arguments.Count -gt 1) { throw (New-UfwError 'err.backupUsage') }
    if ($Arguments.Count -eq 1) {
        $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Arguments[0])
    } else {
        if (-not $script:DryRun -and -not (Initialize-UfwStateDir)) { throw (New-UfwError 'err.backupAdmin') }
        $path = Join-Path (Get-UfwBackupDir) ('ufw-backup-{0:yyyyMMdd-HHmmss}.json' -f (Get-Date))
    }
    if ((Test-Path -LiteralPath $path) -and -not $script:Force) { throw (New-UfwError 'err.fileExists' $path) }
    if ($script:DryRun) {
        Write-UfwLine (Get-UfwText 'backup.dryRun' $path) 'warn'
        if ($script:Json) { Write-UfwJson 'backup' ([ordered]@{ path = $path; rules = @(Get-UfwRuleEntries).Count; written = $false }) }
        return 0
    }
    try { $count = Save-UfwBackup $path }
    catch { throw (New-UfwError 'err.backupWrite' $path $_.Exception.Message) }
    if ($script:Json) { Write-UfwJson 'backup' ([ordered]@{ path = $path; rules = $count; written = $true }) }
    else { Write-UfwLine (Get-UfwText 'backup.saved' $count $path) 'ok' }
    return 0
}

function Assert-UfwKeys($Object, [string[]]$Allowed, [string]$Where) {
    if ($Object -isnot [System.Management.Automation.PSCustomObject]) { throw (New-UfwError 'err.backupInvalid' $Where) }
    foreach ($p in $Object.PSObject.Properties) {
        if ($Allowed -cnotcontains $p.Name) { throw (New-UfwError 'err.backupInvalid' "$Where.$($p.Name)") }
    }
}

function ConvertFrom-UfwBackupRule($Item, [int]$Number) {
    $where = "rules[$Number]"
    Assert-UfwKeys $Item @('action', 'direction', 'protocol', 'from', 'to', 'interface', 'program', 'comment', 'enabled') $where
    if ([string]$Item.action -cnotin @('allow', 'deny')) { throw (New-UfwError 'err.backupInvalid' "$where.action") }
    if ([string]$Item.direction -cnotin @('in', 'out')) { throw (New-UfwError 'err.backupInvalid' "$where.direction") }
    $protocol = ConvertTo-UfwProtocol ([string]$Item.protocol)

    $sides = @{}
    foreach ($side in @('from', 'to')) {
        Assert-UfwKeys $Item.$side @('addresses', 'ports') "$where.$side"
        $addresses = @()
        foreach ($a in @($Item.$side.addresses | Where-Object { $_ })) {
            $addresses += @(ConvertTo-UfwAddressList (ConvertTo-UfwCidr ([string]$a)))
        }
        $ports = @()
        foreach ($p in @($Item.$side.ports | Where-Object { $_ })) {
            if ([string]$p -notmatch '^\d+(-\d+)?$') { throw (New-UfwError 'err.backupInvalid' "$where.$side.ports") }
            $ports += @((ConvertTo-UfwPortSpec ([string]$p)).Ports)
        }
        $sides[$side] = @{ Addr = $addresses; Port = $ports }
    }
    if (($sides.from.Port.Count + $sides.to.Port.Count) -gt 0 -and $protocol -notin @('TCP', 'UDP')) {
        throw (New-UfwError 'err.portsProtocol')
    }

    $program = [string]$Item.program
    if ($program -and ($program -notmatch '^[A-Za-z]:\\' -or $program -match '[\x00-\x1F"*?<>|]')) {
        throw (New-UfwError 'err.backupInvalid' "$where.program")
    }
    $interface = [string]$Item.interface
    if ($interface -match '[\x00-\x1F*?]') { throw (New-UfwError 'err.backupInvalid' "$where.interface") }

    $verb = [string]$Item.action
    return [pscustomobject]@{
        Verb      = $verb
        Action    = $(if ($verb -eq 'allow') { 'Allow' } else { 'Block' })
        Direction = $(if ([string]$Item.direction -eq 'out') { 'Outbound' } else { 'Inbound' })
        Protocol  = $protocol
        FromAddr  = $(if ($sides.from.Addr.Count) { $sides.from.Addr } else { @('Any') })
        FromPort  = $sides.from.Port
        ToAddr    = $(if ($sides.to.Addr.Count) { $sides.to.Addr } else { @('Any') })
        ToPort    = $sides.to.Port
        Interface = $interface
        Program   = $program
        Comment   = ConvertTo-UfwComment ([string]$Item.comment)
        Enabled   = ($Item.enabled -ne $false)
    }
}

function Read-UfwBackup([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw (New-UfwError 'err.fileMissing' $Path) }
    if ((Get-Item -LiteralPath $Path).Length -gt 2MB) { throw (New-UfwError 'err.backupInvalid' 'size') }
    try { $data = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json }
    catch { throw (New-UfwError 'err.backupInvalid' 'JSON') }
    if (-not $data -or [string]$data.format -cne $script:BackupFormat) { throw (New-UfwError 'err.backupFormat') }
    if ([string]$data.formatVersion -ne [string]$script:BackupFormatVersion) {
        throw (New-UfwError 'err.backupVersion' ([string]$data.formatVersion) ([string]$data.createdBy))
    }
    Assert-UfwKeys $data @('format', 'formatVersion', 'createdBy', 'createdAt', 'settings', 'rules') 'file'

    $items = @($data.rules | Where-Object { $null -ne $_ })
    if ($items.Count -gt 2000) { throw (New-UfwError 'err.backupInvalid' 'rules') }
    $rules = @()
    for ($i = 0; $i -lt $items.Count; $i++) { $rules += ConvertFrom-UfwBackupRule $items[$i] $i }

    $settings = $null
    if ($data.settings) {
        Assert-UfwKeys $data.settings @('enabled', 'incoming', 'outgoing', 'logging') 'settings'
        $s = $data.settings
        if ($s.enabled -isnot [bool] -or [string]$s.incoming -cnotin @('allow', 'deny', 'mixed') -or
            [string]$s.outgoing -cnotin @('allow', 'deny', 'mixed') -or [string]$s.logging -cnotin @('off', 'low', 'medium', 'high', 'full')) {
            throw (New-UfwError 'err.backupInvalid' 'settings')
        }
        $settings = $s
    }
    return [pscustomobject]@{ Rules = @($rules); Settings = $settings }
}

function Get-UfwConflictKey([string]$Key) { return ($Key -replace '\|act=[a-z]+', '') }

function Get-UfwRestorePlan {
    param($Rules, $Entries, [bool]$Replace)
    $adds = @(); $unchanged = @(); $conflicts = @(); $unavailable = @(); $removes = @()
    $current = @{}
    foreach ($e in $Entries) { $current[$e.Key] = $e }
    $wanted = @{}

    foreach ($rule in $Rules) {
        $key = Get-UfwExpandedKey $rule
        if ($wanted.ContainsKey($key)) { continue }
        $wanted[$key] = $true
        if ($current.ContainsKey($key)) { $unchanged += $rule; continue }
        try {
            if ($rule.Interface) { Assert-UfwInterface $rule.Interface }
            if ($rule.Program) { Assert-UfwProgram $rule.Program }
        } catch {
            $unavailable += [pscustomobject]@{ Rule = $rule; Reason = $_.Exception.Message }
            continue
        }
        $other = Get-UfwConflictKey $key
        if (-not $Replace -and @($Entries | Where-Object { (Get-UfwConflictKey $_.Key) -eq $other }).Count -gt 0) {
            $conflicts += $rule
            continue
        }
        $adds += $rule
    }
    if ($Replace) { $removes = @($Entries | Where-Object { -not $wanted.ContainsKey($_.Key) }) }
    return [pscustomobject]@{ Add = @($adds); Unchanged = @($unchanged); Conflict = @($conflicts); Unavailable = @($unavailable); Remove = @($removes) }
}

function ConvertTo-UfwPlanData($Plan, [string]$Path, [bool]$Applied) {
    return [ordered]@{
        path        = $Path
        applied     = $Applied
        add         = @($Plan.Add | ForEach-Object { Format-UfwShapeText $_ })
        remove      = @($Plan.Remove | ForEach-Object { Format-UfwShapeText $_.Shape })
        unchanged   = @($Plan.Unchanged | ForEach-Object { Format-UfwShapeText $_ })
        conflicts   = @($Plan.Conflict | ForEach-Object { Format-UfwShapeText $_ })
        unavailable = @($Plan.Unavailable | ForEach-Object { [ordered]@{ rule = (Format-UfwShapeText $_.Rule); reason = $_.Reason } })
    }
}

function Show-UfwRestorePlan($Plan) {
    Write-UfwLine (Get-UfwText 'restore.preview')
    foreach ($r in $Plan.Add) { Write-UfwLine "  + $(Format-UfwShapeText $r)" 'ok' }
    foreach ($e in $Plan.Remove) { Write-UfwLine "  - $(Format-UfwShapeText $e.Shape)" 'deny' }
    foreach ($r in $Plan.Conflict) { Write-UfwLine "  ! $(Format-UfwShapeText $r)  ($(Get-UfwText 'restore.conflict'))" 'warn' }
    foreach ($u in $Plan.Unavailable) { Write-UfwLine "  ! $(Format-UfwShapeText $u.Rule)  ($($u.Reason))" 'warn' }
    Write-UfwLine (Get-UfwText 'restore.summary' $Plan.Add.Count $Plan.Remove.Count $Plan.Unchanged.Count ($Plan.Conflict.Count + $Plan.Unavailable.Count)) 'muted'
}

function Invoke-UfwRestoreSettings($Settings) {
    if (-not $Settings) { return }
    if ($Settings.incoming -ne 'mixed') { [void](Invoke-UfwDefault @([string]$Settings.incoming, 'incoming')) }
    if ($Settings.outgoing -ne 'mixed') { [void](Invoke-UfwDefault @([string]$Settings.outgoing, 'outgoing')) }
    [void](Invoke-UfwLogging @([string]$Settings.logging))
    if ($Settings.enabled) { [void](Invoke-UfwEnable) } else { [void](Invoke-UfwDisable) }
}

function Invoke-UfwRestore([string[]]$Arguments) {
    $replace = $false
    $withSettings = $false
    $file = ''
    foreach ($a in $Arguments) {
        if ($a -eq '--replace') { $replace = $true }
        elseif ($a -eq '--settings') { $withSettings = $true }
        elseif ($a.StartsWith('-') -or $file) { throw (New-UfwError 'err.restoreUsage') }
        else { $file = $a }
    }
    if (-not $file) { throw (New-UfwError 'err.restoreUsage') }
    if ($script:Json -and -not $script:DryRun) { throw (New-UfwError 'err.jsonRestore') }

    $path = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($file)
    $backup = Read-UfwBackup $path
    $plan = Get-UfwRestorePlan -Rules $backup.Rules -Entries @(Get-UfwRuleEntries) -Replace $replace

    if ($script:Json) {
        Write-UfwJson 'restore' (ConvertTo-UfwPlanData $plan $path $false)
        return 0
    }
    Show-UfwRestorePlan $plan
    if ($withSettings -and $backup.Settings) {
        $s = $backup.Settings
        Write-UfwLine (Get-UfwText 'restore.settings' $s.enabled.ToString().ToLowerInvariant() $s.incoming $s.outgoing $s.logging)
    }
    if ($script:DryRun) { Write-UfwLine (Get-UfwText 'restore.dryRun') 'warn'; return 0 }

    $changes = $plan.Add.Count + $plan.Remove.Count
    if ($changes -eq 0 -and -not $withSettings) { Write-UfwLine (Get-UfwText 'restore.nothing') 'ok'; return 0 }
    if (-not (Confirm-UfwAction (Get-UfwText 'restore.confirm'))) { Write-UfwLine (Get-UfwText 'aborted') 'muted'; return 0 }
    if (-not (New-UfwAutoBackup) -and -not $script:Force) { throw (New-UfwError 'err.backupRequired') }

    $sequence = Get-UfwNextSequence @(Get-UfwRuleEntries)
    foreach ($rule in $plan.Add) {
        New-UfwFirewallRule -Rule $rule -Sequence $sequence -Enabled $rule.Enabled
        Write-UfwLine "$(Get-UfwText 'rule.added'): $(Format-UfwShapeText $rule)" 'ok'
        $sequence++
    }
    foreach ($e in $plan.Remove) { Remove-UfwEntry $e }
    if ($withSettings) { Invoke-UfwRestoreSettings $backup.Settings }
    Write-UfwAudit "restore $path" "OK ($($plan.Add.Count) added, $($plan.Remove.Count) removed)"
    return 0
}
