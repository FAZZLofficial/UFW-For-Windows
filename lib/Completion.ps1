$script:CompletionStart = '# >>> UFW for Windows completion >>>'
$script:CompletionEnd = '# <<< UFW for Windows completion <<<'

function Get-UfwProfilePaths {
    $documents = [Environment]::GetFolderPath('MyDocuments')
    $paths = @(Join-Path $documents 'WindowsPowerShell\profile.ps1')
    $core = Join-Path $documents 'PowerShell\profile.ps1'
    if ((Test-Path -LiteralPath $core) -or (Get-Command pwsh.exe -ErrorAction SilentlyContinue)) { $paths += $core }
    return $paths
}

function Get-UfwCompletionScript { return (Join-Path $script:AppRoot 'completion\ufw-completion.ps1') }

function Get-UfwCompletionBlock {
    $path = Get-UfwCompletionScript
    $expression = "'" + $path.Replace("'", "''") + "'"
    if ($env:LOCALAPPDATA -and $path.StartsWith($env:LOCALAPPDATA + '\', [System.StringComparison]::OrdinalIgnoreCase)) {
        $expression = "(Join-Path `$env:LOCALAPPDATA '" + $path.Substring($env:LOCALAPPDATA.Length + 1).Replace("'", "''") + "')"
    }
    return @(
        $script:CompletionStart
        "`$ufwCompletion = $expression"
        'if (Test-Path -LiteralPath $ufwCompletion) { . $ufwCompletion }'
        $script:CompletionEnd
    ) -join "`r`n"
}

function Read-UfwProfile([string]$Path) {
    $result = [pscustomobject]@{ Text = ''; Encoding = (New-Object System.Text.UTF8Encoding($true)) }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $result }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $skip = 0
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $skip = 3 }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) { $result.Encoding = [System.Text.Encoding]::Unicode; $skip = 2 }
    elseif ($bytes.Length -ge 2 -and $bytes[0] -eq 0xFE -and $bytes[1] -eq 0xFF) { $result.Encoding = [System.Text.Encoding]::BigEndianUnicode; $skip = 2 }
    else { $result.Encoding = [System.Text.Encoding]::GetEncoding(28591) }
    $result.Text = $result.Encoding.GetString($bytes, $skip, $bytes.Length - $skip)
    return $result
}

function Remove-UfwCompletionText([string]$Text) {
    $pattern = '(?:\r?\n)?' + [regex]::Escape($script:CompletionStart) + '.*?' + [regex]::Escape($script:CompletionEnd) + '(?:\r?\n)?'
    return [regex]::Replace($Text, $pattern, '', [System.Text.RegularExpressions.RegexOptions]::Singleline)
}

function Install-UfwCompletion([string]$ProfilePath) {
    $profileData = Read-UfwProfile $ProfilePath
    $text = Remove-UfwCompletionText $profileData.Text
    if ($text) { $text += "`r`n" }
    $text += (Get-UfwCompletionBlock) + "`r`n"
    $dir = Split-Path -Parent $ProfilePath
    if (-not (Test-Path -LiteralPath $dir)) { New-Item -ItemType Directory -Path $dir -Force | Out-Null }
    [System.IO.File]::WriteAllText($ProfilePath, $text, $profileData.Encoding)
}

function Uninstall-UfwCompletion([string]$ProfilePath) {
    $profileData = Read-UfwProfile $ProfilePath
    if (-not $profileData.Text.Contains($script:CompletionStart)) { return $false }
    [System.IO.File]::WriteAllText($ProfilePath, (Remove-UfwCompletionText $profileData.Text), $profileData.Encoding)
    return $true
}

function Invoke-UfwCompletion([string[]]$Arguments) {
    $action = if ($Arguments.Count -gt 0) { $Arguments[0].ToLowerInvariant() } else { 'status' }
    if ($action -notin @('install', 'uninstall', 'status') -or $Arguments.Count -gt 1) { throw (New-UfwError 'err.completionUsage') }
    if ($script:Json -and $action -ne 'status') { throw (New-UfwError 'err.jsonUnsupported' "completion $action") }

    $profiles = @(Get-UfwProfilePaths)
    if ($action -eq 'status') {
        $rows = @($profiles | ForEach-Object { [ordered]@{ profile = $_; installed = (Read-UfwProfile $_).Text.Contains($script:CompletionStart) } })
        if ($script:Json) {
            Write-UfwJson 'completion' ([ordered]@{ script = (Get-UfwCompletionScript); profiles = $rows })
        } else {
            foreach ($r in $rows) {
                $state = if ($r.installed) { Get-UfwText 'completion.on' } else { Get-UfwText 'completion.off' }
                Write-UfwLine ('{0,-10} {1}' -f $state, $r.profile)
            }
        }
        return 0
    }

    foreach ($path in $profiles) {
        if ($script:DryRun) { Write-UfwLine (Get-UfwText 'completion.dryRun' $path) 'warn'; continue }
        if ($action -eq 'install') {
            Install-UfwCompletion $path
            Write-UfwLine (Get-UfwText 'completion.installed' $path) 'ok'
        } elseif (Uninstall-UfwCompletion $path) {
            Write-UfwLine (Get-UfwText 'completion.removed' $path) 'ok'
        }
    }
    if ($action -eq 'install') {
        Write-UfwLine (Get-UfwText 'completion.hint') 'muted'
        if ((Get-ExecutionPolicy) -in @('Restricted', 'AllSigned')) { Write-UfwWarning (Get-UfwText 'completion.policy') }
    }
    return 0
}
