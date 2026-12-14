function Get-UfwUserDir {
    if ($env:UFW_CONFIG_DIR) { return $env:UFW_CONFIG_DIR }
    return (Join-Path $env:LOCALAPPDATA 'UFW-Windows')
}

function Read-UfwJsonFile([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try {
        if ((Get-Item -LiteralPath $Path).Length -gt 65536) { return $null }
        return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
    } catch {
        return $null
    }
}

function Write-UfwTextFile([string]$Path, [string]$Text) {
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Get-UfwSettings {
    $settings = [ordered]@{ language = 'en'; updateCheck = $true }
    $data = Read-UfwJsonFile (Join-Path (Get-UfwUserDir) 'config.json')
    if ($data) {
        if ([string]$data.language -match '^([a-z]{2}|auto)$') { $settings.language = [string]$data.language }
        if ($data.updateCheck -is [bool]) { $settings.updateCheck = $data.updateCheck }
    }
    return $settings
}

function Save-UfwSettings($Settings) {
    Write-UfwTextFile (Join-Path (Get-UfwUserDir) 'config.json') (ConvertTo-Json -InputObject $Settings)
}

function ConvertTo-UfwSettingsData($Settings) {
    return [ordered]@{
        language           = $Settings.language
        updateCheck        = $Settings.updateCheck
        availableLanguages = @(Get-UfwLanguages)
    }
}

function Invoke-UfwConfig([string[]]$Arguments) {
    $action = if ($Arguments.Count -gt 0) { $Arguments[0].ToLowerInvariant() } else { 'list' }
    $settings = Get-UfwSettings

    if ($action -eq 'set') {
        if ($Arguments.Count -ne 3) { throw (New-UfwError 'err.configUsage') }
        $key = $Arguments[1].ToLowerInvariant()
        $value = $Arguments[2].ToLowerInvariant()
        switch ($key) {
            'language' {
                if ($value -ne 'auto' -and (Get-UfwLanguages) -notcontains $value) {
                    throw (New-UfwError 'err.configLanguage' $value ((@('auto') + (Get-UfwLanguages)) -join ', '))
                }
                $settings.language = $value
            }
            'update-check' {
                if ($value -notin @('on', 'off')) { throw (New-UfwError 'err.configOnOff') }
                $settings.updateCheck = ($value -eq 'on')
            }
            default { throw (New-UfwError 'err.configUsage') }
        }
        if ($script:DryRun) {
            Write-UfwLine (Get-UfwText 'config.dryRun' $key $value) 'warn'
        } else {
            Save-UfwSettings $settings
            if (-not $script:Json -and $key -eq 'language') { Set-UfwLanguage $value }
            Write-UfwLine (Get-UfwText 'config.saved' $key $value) 'ok'
        }
        if ($script:Json) { Write-UfwJson 'config' (ConvertTo-UfwSettingsData $settings) }
        return 0
    }

    if ($action -notin @('list', 'get')) { throw (New-UfwError 'err.configUsage') }
    $values = [ordered]@{
        'language'     = $settings.language
        'update-check' = $(if ($settings.updateCheck) { 'on' } else { 'off' })
    }
    if ($action -eq 'get') {
        if ($Arguments.Count -ne 2 -or -not $values.Contains($Arguments[1].ToLowerInvariant())) { throw (New-UfwError 'err.configUsage') }
        $key = $Arguments[1].ToLowerInvariant()
        if ($script:Json) { Write-UfwJson 'config' ([ordered]@{ key = $key; value = $values[$key] }) }
        else { Write-UfwLine $values[$key] }
        return 0
    }
    if ($script:Json) {
        Write-UfwJson 'config' (ConvertTo-UfwSettingsData $settings)
    } else {
        foreach ($key in $values.Keys) { Write-UfwLine ('{0,-14} {1}' -f $key, $values[$key]) }
    }
    return 0
}
