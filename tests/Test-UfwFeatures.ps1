[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidOverwritingBuiltInCmdlets', '', Justification = 'Mocks')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Mocks')]
param()

. (Join-Path $PSScriptRoot 'Guard.ps1')
$env:UFW_SKIP_MAIN = '1'
$root = Split-Path -Parent $PSScriptRoot
. (Join-Path $root 'ufw.ps1')

$fail = 0; $pass = 0
function Check([string]$Name, [bool]$Cond, [string]$Detail = '') {
    if ($Cond) { $script:pass++; Write-Host "PASS $Name" -ForegroundColor Green }
    else { $script:fail++; Write-Host "FAIL $Name $Detail" -ForegroundColor Red }
}
function Get-ErrorCode([scriptblock]$Block) {
    try { & $Block | Out-Null; return '' } catch { return [string]$_.Exception.Data['UfwCode'] }
}
function Invoke-Captured([string[]]$Argv) {
    $writer = New-Object System.IO.StringWriter
    $old = [Console]::Out
    [Console]::SetOut($writer)
    try { $code = Invoke-UfwMain -Argv $Argv } finally { [Console]::SetOut($old) }
    return [pscustomobject]@{ Code = $code; Text = $writer.ToString().Trim() }
}

$work = $env:UFW_CONFIG_DIR
New-Item -ItemType Directory -Path $work -Force | Out-Null
function Get-UfwStateDir { return (Join-Path $env:UFW_CONFIG_DIR 'state') }

function Get-NetFirewallProfile { @([pscustomobject]@{ Enabled = 'True'; DefaultInboundAction = 'Block'; DefaultOutboundAction = 'Allow'; LogBlocked = 'True'; LogAllowed = 'False'; LogMaxSizeKilobytes = 4096 }) }
function New-Entry([string]$Verb, [string]$Port, [string]$Comment = '') {
    $x = (Expand-UfwRule (ConvertFrom-UfwRuleTokens -Verb $Verb -Tokens @("$Port/tcp")))[0]
    $x.Comment = $Comment
    return [pscustomobject]@{ Name = "UFW-00001-$Port"; Rule = $null; Key = (Get-UfwExpandedKey $x); Shape = $x; Enabled = $true }
}
$script:Entries = @((New-Entry 'allow' '22' 'admin'), (New-Entry 'deny' '23'))
function Get-UfwRuleEntries { $script:Entries }

Check 'VERSION file is read' ($script:UfwVersion -eq (Get-Content (Join-Path $root 'VERSION') -TotalCount 1).Trim())
Check 'semver newer minor' ((Compare-UfwVersion '1.10.0' '1.9.9') -eq 1)
Check 'semver equal with v prefix' ((Compare-UfwVersion 'v1.2.0' '1.2.0') -eq 0)
Check 'semver prerelease is older' ((Compare-UfwVersion '1.3.0-rc.1' '1.3.0') -eq -1)
Check 'semver prerelease numeric order' ((Compare-UfwVersion '1.3.0-rc.2' '1.3.0-rc.11') -eq -1)
Check 'semver invalid input rejected' ((Get-ErrorCode { Compare-UfwVersion 'latest' '1.0.0' }) -eq 'badVersion')

Check 'mask becomes prefix' ((ConvertTo-UfwCidr '192.168.1.0/255.255.255.0') -eq '192.168.1.0/24')
Check 'host mask is dropped' ((ConvertTo-UfwCidr '10.0.0.5/255.255.255.255') -eq '10.0.0.5')
Check 'ipv6 prefix kept' ((ConvertTo-UfwCidr 'fd00::/8') -eq 'fd00::/8')
$typed = Get-UfwRuleKey -Direction 'Inbound' -Action 'Allow' -Protocol 'TCP' -LocalPort @('22') -RemoteAddress @('192.168.1.0/24')
$stored = Get-UfwRuleKey -Direction 'Inbound' -Action 'Allow' -Protocol 'TCP' -LocalPort @('22') -RemoteAddress @('192.168.1.0/255.255.255.0')
Check 'typed CIDR matches stored rule' ($typed -eq $stored)

$en = Get-Content (Join-Path $root 'lang\en.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$enKeys = @($en.PSObject.Properties.Name)
foreach ($file in Get-ChildItem (Join-Path $root 'lang') -Filter '*.json') {
    $other = Get-Content $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
    $diff = @(Compare-Object $enKeys @($other.PSObject.Properties.Name))
    Check "$($file.Name) has the same keys as English" ($diff.Count -eq 0) (($diff | ForEach-Object InputObject) -join ',')
    $bad = @($enKeys | Where-Object {
        $a = @([regex]::Matches([string]$en.$_, '\{\d\}') | ForEach-Object Value | Sort-Object -Unique) -join ''
        $b = @([regex]::Matches([string]$other.$_, '\{\d\}') | ForEach-Object Value | Sort-Object -Unique) -join ''
        $a -ne $b
    })
    Check "$($file.Name) uses the same placeholders" ($bad.Count -eq 0) ($bad -join ',')
}
$sources = @(Join-Path $root 'ufw.ps1') + @(Get-ChildItem (Join-Path $root 'lib') -Filter '*.ps1' | ForEach-Object FullName)
$used = @($sources | ForEach-Object { [regex]::Matches((Get-Content $_ -Raw), "(?:Get-UfwText|New-UfwError) '([A-Za-z_]+\.[A-Za-z_]+)'|'(help\.[A-Za-z]+)'") } |
    ForEach-Object { if ($_.Groups[1].Success) { $_.Groups[1].Value } else { $_.Groups[2].Value } } | Sort-Object -Unique)
$missing = @($used | Where-Object { $enKeys -cnotcontains $_ })
Check 'every used message key exists' ($missing.Count -eq 0) ($missing -join ',')
Set-UfwLanguage 'de'
Check 'German text loads with umlauts' ((Get-UfwText 'rule.deleted') -eq ('Regel gel' + [char]0x00F6 + 'scht'))
Set-UfwLanguage 'xx'
Check 'unknown language falls back to English' ($script:Language -eq 'en' -and (Get-UfwText 'aborted') -eq 'Aborted.')

$r = Invoke-Captured @('config', 'set', 'language', 'de')
Check 'config set language' ($r.Code -eq 0 -and (Get-UfwSettings).language -eq 'de')
$r = Invoke-Captured @('--json', 'config', 'get', 'language')
Check 'config get as JSON' (($r.Text | ConvertFrom-Json).data.value -eq 'de')
[void](Invoke-Captured @('config', 'set', 'update-check', 'off'))
Check 'update check can be disabled' (-not (Get-UfwSettings).updateCheck)
Check 'invalid language rejected' ((Invoke-Captured @('config', 'set', 'language', 'zz')).Code -eq 1)

$r = Invoke-Captured @('--json', 'status')
$j = $r.Text | ConvertFrom-Json
Check 'status JSON envelope' ($r.Code -eq 0 -and $j.schemaVersion -eq 1 -and $j.success -and $j.command -eq 'status' -and $null -eq $j.error)
Check 'status JSON has only the JSON document' ($r.Text.StartsWith('{') -and $r.Text.EndsWith('}'))
Check 'status JSON rule fields' (@($j.data.rules).Count -eq 2 -and $j.data.rules[0].number -eq 1 -and $j.data.rules[0].action -eq 'allow' -and @($j.data.rules[0].to.ports)[0] -eq '22' -and $j.data.rules[0].comment -eq 'admin')
Check 'status JSON keeps arrays' ($r.Text -match '"ports":\["22"\]' -and $r.Text -match '"addresses":\[\]')
Check 'JSON output has no ANSI codes' ($r.Text -notmatch [string][char]27)
$r = Invoke-Captured @('--json', '--lang', 'de', 'status')
Check 'JSON values ignore the language' (($r.Text | ConvertFrom-Json).data.defaults.incoming -eq 'deny')
$script:Entries = @((New-Entry 'allow' '22' ('B' + [char]0x00FC + 'ro')))
$r = Invoke-Captured @('--json', 'status')
Check 'JSON is pure ASCII and round-trips umlauts' ($r.Text -notmatch '[^\x20-\x7E]' -and ($r.Text | ConvertFrom-Json).data.rules[0].comment -eq ('B' + [char]0x00FC + 'ro'))
$script:Entries = @()
$r = Invoke-Captured @('--json', 'status')
Check 'empty rule list stays an array' ($r.Text -match '"rules":\[\]')
$r = Invoke-Captured @('--json', 'show', 'added')
Check 'show added JSON' (($r.Text | ConvertFrom-Json).command -eq 'show added' -and $r.Text -match '"commands":\[\]')
$r = Invoke-Captured @('--json', 'version')
Check 'version JSON' (($r.Text | ConvertFrom-Json).data.version -eq $script:UfwVersion)
$r = Invoke-Captured @('--json', 'enable')
$j = $r.Text | ConvertFrom-Json
Check 'write command refuses JSON before running' ($r.Code -eq 1 -and -not $j.success -and $j.error.code -eq 'jsonUnsupported')
$r = Invoke-Captured @('--json', 'nonsense')
Check 'unknown command gives JSON error' ($r.Code -eq 1 -and -not ($r.Text | ConvertFrom-Json).success)
$script:Entries = @((New-Entry 'allow' '22' 'admin'), (New-Entry 'deny' '23'))

$script:ApiTag = 'v9.0.0'
function Invoke-UfwHttpJson {
    [pscustomobject]@{ tag_name = $script:ApiTag; draft = $false; prerelease = $false; published_at = '2026-12-01T00:00:00Z'
        html_url = "https://github.com/FAZZLofficial/UFW-For-Windows/releases/tag/$($script:ApiTag)"; assets = @() }
}
$r = Invoke-Captured @('--json', 'update', '--check')
$j = $r.Text | ConvertFrom-Json
Check 'update check reports a newer release' ($r.Code -eq 0 -and $j.data.updateAvailable -and $j.data.latestVersion -eq '9.0.0')
Check 'update check caches the result' ((Get-UfwUpdateCache).LatestVersion -eq '9.0.0')
$script:ApiTag = "v$($script:UfwVersion)"
Check 'same version is not an update' (-not ((Invoke-Captured @('--json', 'update', '--check')).Text | ConvertFrom-Json).data.updateAvailable)
$script:ApiTag = 'v9.0.0-beta.1'
Check 'prerelease tag is ignored' ((Get-ErrorCode { Get-UfwLatestRelease }) -eq 'noRelease')
function Invoke-UfwHttpJson { [pscustomobject]@{ tag_name = 'v9.0.0'; html_url = 'https://example.com/releases/tag/v9.0.0'; assets = @() } }
Check 'foreign release URL is rejected' ((Get-ErrorCode { Get-UfwLatestRelease }) -eq 'releaseInvalid')
function Invoke-UfwHttpJson { throw 'The remote name could not be resolved' }
$r = Invoke-Captured @('--json', 'update', '--check')
Check 'offline gives a clear error' ($r.Code -eq 1 -and ($r.Text | ConvertFrom-Json).error.code -eq 'network')
Check 'asset from another host is rejected' ((Get-ErrorCode { Get-UfwReleaseAsset ([pscustomobject]@{ Assets = @([pscustomobject]@{ name = 'a.exe'; browser_download_url = 'https://example.com/a.exe' }) }) 'a.exe' }) -eq 'assetMissing')
Check 'checksum line is matched by exact name' ((Get-UfwChecksum ("$('a' * 64)  other.exe`n$('b' * 64) *setup.exe") 'setup.exe') -eq ('b' * 64))

$sample = Join-Path $work 'sample.exe'
Set-Content -LiteralPath $sample -Value 'not a real installer'
$sampleHash = (Get-FileHash $sample -Algorithm SHA256).Hash.ToLowerInvariant()
Check 'wrong checksum is refused' ((Get-ErrorCode { Test-UfwInstallerFile -Path $sample -ExpectedHash ('0' * 64) -Version '9.0.0' }) -eq 'hashMismatch')
Check 'wrong API digest is refused' ((Get-ErrorCode { Test-UfwInstallerFile -Path $sample -ExpectedHash $sampleHash -ApiDigest ('sha256:' + ('0' * 64)) -Version '9.0.0' }) -eq 'hashMismatch')
$signatureResult = Get-ErrorCode { Test-UfwInstallerFile -Path $sample -ExpectedHash $sampleHash -ExpectedPublisher 'Someone' -Version '9.0.0' }
Check 'unsigned file is refused when a publisher is required' ($signatureResult -in @('signaturePublisher', 'signatureInvalid')) $signatureResult

$script:Started = 0
function Start-Process { $script:Started++; return [pscustomobject]@{ ExitCode = 0 } }
function Save-UfwDownload([string]$Uri, [string]$Path) { Set-Content -LiteralPath $Path -Value 'tampered' }
function Get-UfwDownloadText([string]$Uri) { return "$('0' * 64)  UFW-Windows-Setup-v9.0.0.exe" }
function Test-UfwAdmin { return $false }
$script:InstallInfo = [pscustomobject]@{ InstallMode = 'AllUsers'; OwnerSid = ''; OwnerName = ''; InstallSource = 'setup' }
$script:UpdatePublisher = 'Someone'
Check 'all-users update needs an administrator' ((Get-ErrorCode { Invoke-UfwInstallerUpdate ([pscustomobject]@{ Version = '9.0.0'; Url = 'u'; Assets = @(
    [pscustomobject]@{ name = 'UFW-Windows-Setup-v9.0.0.exe'; browser_download_url = 'https://github.com/FAZZLofficial/UFW-For-Windows/releases/download/v9.0.0/a' },
    [pscustomobject]@{ name = 'SHA256SUMS.txt'; browser_download_url = 'https://github.com/FAZZLofficial/UFW-For-Windows/releases/download/v9.0.0/b' }) }) }) -eq 'adminRequired')
function Test-UfwAdmin { return $true }
function New-UfwWorkDir { return (New-Item -ItemType Directory -Path (Join-Path $work ([guid]::NewGuid().ToString('N')))).FullName }
$base = 'https://github.com/FAZZLofficial/UFW-For-Windows/releases/download/v9.0.0'
$release = [pscustomobject]@{ Version = '9.0.0'; Url = 'u'; Assets = @(
    [pscustomobject]@{ name = 'UFW-Windows-Setup-v9.0.0.exe'; browser_download_url = "$base/UFW-Windows-Setup-v9.0.0.exe" },
    [pscustomobject]@{ name = 'SHA256SUMS.txt'; browser_download_url = "$base/SHA256SUMS.txt" }) }
$script:InstallInfo = [pscustomobject]@{ InstallMode = 'AllUsers'; OwnerSid = ''; OwnerName = ''; InstallSource = 'setup' }
$script:UpdatePublisher = 'Someone'
Check 'tampered download aborts the update' ((Get-ErrorCode { Invoke-UfwInstallerUpdate $release }) -eq 'hashMismatch')
Check 'tampered download is never executed' ($script:Started -eq 0)
$script:UpdatePublisher = ''

$file = Join-Path $work 'backup.json'
$r = Invoke-Captured @('backup', $file)
$saved = Get-Content $file -Raw -Encoding UTF8 | ConvertFrom-Json
Check 'backup writes a versioned file' ($r.Code -eq 0 -and $saved.formatVersion -eq 1 -and @($saved.rules).Count -eq 2)
Check 'backup does not overwrite silently' ((Invoke-Captured @('backup', $file)).Code -eq 1)
$backup = Read-UfwBackup $file
$plan = Get-UfwRestorePlan -Rules $backup.Rules -Entries $script:Entries -Replace $false
Check 'restoring the current state changes nothing' ($plan.Add.Count -eq 0 -and $plan.Unchanged.Count -eq 2 -and $plan.Remove.Count -eq 0)
$current = @((New-Entry 'deny' '22'), (New-Entry 'allow' '8080'))
$plan = Get-UfwRestorePlan -Rules $backup.Rules -Entries $current -Replace $false
Check 'opposite action is a conflict, not overwritten' ($plan.Conflict.Count -eq 1 -and $plan.Add.Count -eq 1 -and $plan.Remove.Count -eq 0)
$plan = Get-UfwRestorePlan -Rules $backup.Rules -Entries $current -Replace $true
Check 'replace applies the file' ($plan.Add.Count -eq 2 -and $plan.Remove.Count -eq 2 -and $plan.Conflict.Count -eq 0)
$script:Entries = @()
$r = Invoke-Captured @('--json', '--dry-run', 'restore', $file)
Check 'restore dry run previews as JSON' (@(($r.Text | ConvertFrom-Json).data.add).Count -eq 2)
Check 'restore without dry run refuses JSON' ((Invoke-Captured @('--json', 'restore', $file)).Code -eq 1)

$script:Created = @()
function New-NetFirewallRule { param([Parameter(ValueFromRemainingArguments = $true)]$Rest, $Name, $Enabled, $LocalPort) $script:Created += $Name }
$script:DryRun = $false; $script:Force = $true; $script:Json = $false
$code = Invoke-UfwRestore @($file)
Check 'restore creates only UFW rules' ($code -eq 0 -and $script:Created.Count -eq 2 -and @($script:Created | Where-Object { $_ -notlike 'UFW-*' }).Count -eq 0)
Check 'restore writes an automatic backup first' (@(Get-ChildItem (Get-UfwBackupDir) -Filter 'ufw-auto-*.json').Count -ge 1)
$script:Force = $false
Set-Item -Path function:New-NetFirewallRule -Value { throw 'BLOCKED' }

function Write-Bad([string]$Json) { $p = Join-Path $work 'bad.json'; Set-Content -LiteralPath $p -Value $Json -Encoding UTF8; return $p }
$good = Get-Content $file -Raw
Check 'foreign file is rejected' ((Get-ErrorCode { Read-UfwBackup (Write-Bad '{"rules":[]}') }) -eq 'backupFormat')
Check 'newer format is rejected' ((Get-ErrorCode { Read-UfwBackup (Write-Bad ($good -replace '"formatVersion":\s*1', '"formatVersion": 2')) }) -eq 'backupVersion')
Check 'broken JSON is rejected' ((Get-ErrorCode { Read-UfwBackup (Write-Bad '{') }) -eq 'backupInvalid')
Check 'unknown field is rejected' ((Get-ErrorCode { Read-UfwBackup (Write-Bad ($good -replace '"enabled":\s*true,\s*"incoming"', '"script": "calc", "enabled": true, "incoming"')) }) -eq 'backupInvalid')
$evil = ConvertFrom-Json $good
$evil.rules[0].to.ports = @('22; calc.exe')
Check 'injected port text is rejected' ((Get-ErrorCode { ConvertFrom-UfwBackupRule $evil.rules[0] 0 }) -eq 'backupInvalid')
$evil = ConvertFrom-Json $good
$evil.rules[0].program = '\\server\share\x.exe'
Check 'network program path is rejected' ((Get-ErrorCode { ConvertFrom-UfwBackupRule $evil.rules[0] 0 }) -eq 'backupInvalid')
$evil = ConvertFrom-Json $good
$evil.rules[0].from.addresses = @('$(calc)')
Check 'expression in address is rejected' ((Get-ErrorCode { ConvertFrom-UfwBackupRule $evil.rules[0] 0 }) -eq 'address')

$realProgramData = $env:ProgramData
$env:ProgramData = Join-Path $work 'programdata'
function Get-UfwStateDir { return (Join-Path $env:ProgramData 'UFW-Windows') }
function Test-UfwAdmin { return $false }
Write-UfwAudit 'allow 80' 'FAILED'
Check 'non-admin never creates the shared state folder' (-not (Test-Path (Get-UfwStateDir)))
Check 'non-admin backup without a path is refused' ((Invoke-Captured @('backup')).Code -eq 1 -and -not (Test-Path (Get-UfwStateDir)))
$env:ProgramData = $realProgramData

$rules = '(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)'
function Test-Sddl([string]$Sddl) { return (Test-UfwTrustedSecurity (New-UfwDirectorySecurity $Sddl)) }
Check 'administrator-only folder is trusted' (Test-Sddl "O:BAD:P$rules")
Check 'folder owned by a user is rejected' (-not (Test-Sddl "O:BUD:P$rules"))
Check 'inheriting folder is rejected' (-not (Test-Sddl "O:BAD:$rules"))
Check 'extra write access is rejected' (-not (Test-Sddl "O:BAD:P$rules(A;OICI;FA;;;WD)"))
Check 'generic write access is rejected' (-not (Test-Sddl "O:BAD:P$rules(A;OICIIO;GW;;;AU)"))
$me = [System.Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$made = Join-Path $work 'acl-test'
New-UfwDirectory $made (New-UfwDirectorySecurity "D:P(A;OICI;FA;;;$me)")
Check 'folder is created together with its permissions' ((Get-Acl -LiteralPath $made).AreAccessRulesProtected)

$launch = Join-Path $work 'launch.exe'
Copy-Item -LiteralPath (Join-Path $env:SystemRoot 'System32\whoami.exe') -Destination $launch
$held = [System.IO.File]::Open($launch, 'Open', 'Read', 'Read')
$launched = Microsoft.PowerShell.Management\Start-Process -FilePath $launch -WindowStyle Hidden -Wait -PassThru
$held.Dispose()
Check 'a locked download can still be started' ($launched.ExitCode -eq 0)
function Get-UfwStateDir { return (Join-Path $env:UFW_CONFIG_DIR 'state') }

$profileFile = Join-Path $work 'profile.ps1'
$original = [byte[]](0x23, 0x20, 0xE4, 0x0D, 0x0A)
[System.IO.File]::WriteAllBytes($profileFile, $original)
Install-UfwCompletion $profileFile
Install-UfwCompletion $profileFile
$text = [System.IO.File]::ReadAllText($profileFile, [System.Text.Encoding]::GetEncoding(28591))
Check 'completion is added once' (([regex]::Matches($text, '>>> UFW for Windows completion')).Count -eq 1)
Check 'existing profile bytes are preserved' ($text.StartsWith("# $([char]0xE4)`r`n"))
Check 'completion can be removed' ((Uninstall-UfwCompletion $profileFile) -and (([System.IO.File]::ReadAllText($profileFile, [System.Text.Encoding]::GetEncoding(28591))) -notmatch 'UFW for Windows'))

. (Join-Path $root 'completion\ufw-completion.ps1')
function Complete([string]$Line) { @((TabExpansion2 -inputScript $Line -cursorColumn $Line.Length).CompletionMatches | ForEach-Object CompletionText) }
Check 'ufw sta -> status' ((Complete 'ufw sta') -contains 'status')
Check 'ufw up -> update' ((Complete 'ufw up') -contains 'update')
Check 'ufw.cmd works too' ((Complete 'ufw.cmd ver') -contains 'version')
Check 'default offers policies' ((Complete 'ufw default ') -contains 'deny')
Check 'default direction' ((Complete 'ufw default deny in') -contains 'incoming')
Check 'status options' ((Complete 'ufw status num') -contains 'numbered')
Check 'global option before command' ((Complete 'ufw --dry-run all') -contains 'allow')
Check 'proto values' ((Complete 'ufw allow proto ') -contains 'tcp')
Check 'config values' ((Complete 'ufw config set language ') -contains 'de')
Check 'update option' ((Complete 'ufw update --ch') -contains '--check')
$offered = @(Complete 'ufw ' | Sort-Object)
Check 'completion lists exactly the supported commands' (@(Compare-Object $offered @($script:CommandNames | Sort-Object)).Count -eq 0) ($offered -join ',')

$env:NO_COLOR = '1'
Initialize-UfwConsole $false $false
Check 'NO_COLOR disables color' $script:NoColor
$env:NO_COLOR = ''
Initialize-UfwConsole $true $true
Check '--no-color and --ascii' ($script:NoColor -and -not $script:Unicode -and (Get-UfwRuler 3) -eq '---')

Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
Write-Host ''
Write-Host "Passed: $pass  Failed: $fail" -ForegroundColor Cyan
if ($fail -gt 0) { exit 1 }
