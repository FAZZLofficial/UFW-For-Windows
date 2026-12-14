
$ufwCompleter = {
    param($wordToComplete, $commandAst, $cursorPosition)

    $commands = [ordered]@{
        'enable'     = 'Enable the firewall'
        'disable'    = 'Disable the firewall'
        'reload'     = 'Verify the firewall state'
        'reset'      = 'Delete all UFW rules and restore defaults'
        'default'    = 'Set the default policy'
        'logging'    = 'Set the logging level'
        'allow'      = 'Add an allow rule'
        'deny'       = 'Add a deny rule'
        'reject'     = 'Add a reject rule (same as deny on Windows)'
        'delete'     = 'Delete a rule'
        'status'     = 'Show status and rules'
        'show'       = 'Show rules or listening ports'
        'app'        = 'Application profiles (not supported on Windows)'
        'backup'     = 'Save the UFW configuration to a file'
        'restore'    = 'Restore UFW rules from a file'
        'config'     = 'Language and update check settings'
        'completion' = 'Manage tab completion'
        'update'     = 'Check for or install updates'
        'version'    = 'Show the version'
        'help'       = 'Show help'
    }
    $globals = [ordered]@{
        '--dry-run'  = 'Show what would change'
        '--force'    = 'Skip confirmation prompts'
        '--json'     = 'Machine readable output'
        '--no-color' = 'Disable colors'
        '--ascii'    = 'ASCII characters only'
        '--lang'     = 'Language for this call'
        '--version'  = 'Show the version'
        '--help'     = 'Show help'
    }
    $services = 'ssh http https rdp dns smtp imap pop3 ftp smb ldap ntp mssql mysql postgres winrm-http winrm-https wireguard openvpn'.Split(' ')
    $keywords = 'in out on proto from to port program comment'.Split(' ')

    $words = @($commandAst.CommandElements | Select-Object -Skip 1 | Where-Object { $_.Extent.EndOffset -lt $cursorPosition } | ForEach-Object { $_.ToString().ToLowerInvariant() })
    if (-not $wordToComplete -and $words.Count -and $words[-1] -eq '') { $words = @($words | Where-Object { $_ }) }

    $args_ = @()
    for ($i = 0; $i -lt $words.Count; $i++) {
        if ($words[$i] -eq '--lang') { $i++; continue }
        if ($globals.Contains($words[$i])) { continue }
        $args_ += $words[$i]
    }
    $previous = if ($words.Count) { $words[-1] } else { '' }
    $command = if ($args_.Count) { $args_[0] } else { '' }
    $last = if ($args_.Count) { $args_[-1] } else { '' }

    $items = @()
    $described = [ordered]@{}
    if ($previous -eq '--lang') {
        $items = 'en de'.Split(' ')
    } elseif ($wordToComplete.StartsWith('-')) {
        $described = [ordered]@{}
        if ($command -eq 'update') { $described['--check'] = 'Only check, do not install' }
        if ($command -eq 'restore') {
            $described['--replace'] = 'Remove UFW rules that are not in the file'
            $described['--settings'] = 'Also restore defaults, logging and state'
        }
        foreach ($k in $globals.Keys) { $described[$k] = $globals[$k] }
    } elseif (-not $command) {
        $described = $commands
    } else {
        switch ($command) {
            'status'     { $items = 'numbered verbose'.Split(' ') }
            'show'       { if ($args_.Count -eq 1) { $items = 'added listening raw'.Split(' ') } }
            'logging'    { if ($args_.Count -eq 1) { $items = 'on off low medium high full'.Split(' ') } }
            'default'    {
                if ($args_.Count -eq 1) { $items = 'allow deny reject'.Split(' ') }
                elseif ($args_.Count -eq 2) { $items = 'incoming outgoing'.Split(' ') }
            }
            'delete'     {
                if ($args_.Count -eq 1) { $items = 'allow deny reject'.Split(' ') }
                else { $items = $keywords + $services }
            }
            'config'     {
                if ($args_.Count -eq 1) { $items = 'list get set'.Split(' ') }
                elseif ($args_.Count -eq 2) { $items = 'language update-check'.Split(' ') }
                elseif ($args_.Count -eq 3 -and $args_[1] -eq 'set') {
                    $items = if ($args_[2] -eq 'language') { 'en de auto'.Split(' ') } else { 'on off'.Split(' ') }
                }
            }
            'completion' { if ($args_.Count -eq 1) { $items = 'install uninstall status'.Split(' ') } }
            { $_ -in 'allow', 'deny', 'reject' } {
                if ($last -eq 'proto') { $items = 'tcp udp icmp icmpv6 ah esp gre'.Split(' ') }
                elseif ($last -in 'from', 'to') { $items = 'any localsubnet intranet internet defaultgateway'.Split(' ') }
                elseif ($last -eq 'port') { $items = $services }
                elseif ($last -notin 'on', 'program', 'comment') {
                    $items = $keywords
                    if ($args_.Count -eq 1) { $items += $services }
                }
            }
        }
    }
    foreach ($item in $items) { $described[$item] = $item }

    foreach ($key in $described.Keys) {
        if ($key.StartsWith($wordToComplete, [System.StringComparison]::OrdinalIgnoreCase)) {
            [System.Management.Automation.CompletionResult]::new($key, $key, 'ParameterValue', $described[$key])
        }
    }
}

Register-ArgumentCompleter -Native -CommandName 'ufw', 'ufw.cmd' -ScriptBlock $ufwCompleter
