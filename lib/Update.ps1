$script:RepoSlug = 'FAZZLofficial/UFW-For-Windows'
$script:RepoUrl = "https://github.com/$($script:RepoSlug)"
$script:LatestApiUrl = "https://api.github.com/repos/$($script:RepoSlug)/releases/latest"
$script:WingetId = 'FAZZL.UFW'

$script:UpdatePublisher = ''

function ConvertTo-UfwVersion([string]$Text) {
    if ($Text -notmatch '^v?(\d{1,9})\.(\d{1,9})\.(\d{1,9})(?:-([0-9A-Za-z\.\-]+))?(?:\+[0-9A-Za-z\.\-]+)?$') { return $null }
    return [pscustomobject]@{
        Core = @([int]$Matches[1], [int]$Matches[2], [int]$Matches[3])
        Pre  = [string]$Matches[4]
        Text = ($Text -replace '^v', '')
    }
}

function Compare-UfwVersion([string]$Left, [string]$Right) {
    $a = ConvertTo-UfwVersion $Left
    $b = ConvertTo-UfwVersion $Right
    if (-not $a -or -not $b) { throw (New-UfwError 'err.badVersion' $Left $Right) }
    for ($i = 0; $i -lt 3; $i++) {
        if ($a.Core[$i] -ne $b.Core[$i]) { return [Math]::Sign($a.Core[$i] - $b.Core[$i]) }
    }
    if ($a.Pre -ceq $b.Pre) { return 0 }
    if (-not $a.Pre) { return 1 }
    if (-not $b.Pre) { return -1 }
    $x = $a.Pre -split '\.'
    $y = $b.Pre -split '\.'
    for ($i = 0; $i -lt [Math]::Min($x.Count, $y.Count); $i++) {
        $xn = $x[$i] -match '^\d+$'
        $yn = $y[$i] -match '^\d+$'
        if ($xn -and $yn) { $c = [Math]::Sign([long]$x[$i] - [long]$y[$i]) }
        elseif ($xn) { $c = -1 }
        elseif ($yn) { $c = 1 }
        else { $c = [Math]::Sign([string]::CompareOrdinal($x[$i], $y[$i])) }
        if ($c -ne 0) { return $c }
    }
    return [Math]::Sign($x.Count - $y.Count)
}

function Enable-UfwTls {
    try {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    } catch { }
}

function Invoke-UfwHttpJson([string]$Uri) {
    Enable-UfwTls
    $ProgressPreference = 'SilentlyContinue'
    return Invoke-RestMethod -Uri $Uri -Method Get -TimeoutSec 10 -UseBasicParsing -Headers @{ 'User-Agent' = 'UFW-for-Windows'; 'Accept' = 'application/vnd.github+json' }
}

function Save-UfwDownload([string]$Uri, [string]$Path) {
    Enable-UfwTls
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest -Uri $Uri -OutFile $Path -TimeoutSec 300 -UseBasicParsing -Headers @{ 'User-Agent' = 'UFW-for-Windows' }
}

function Get-UfwDownloadText([string]$Uri) {
    Enable-UfwTls
    $ProgressPreference = 'SilentlyContinue'
    $content = (Invoke-WebRequest -Uri $Uri -TimeoutSec 60 -UseBasicParsing -Headers @{ 'User-Agent' = 'UFW-for-Windows' }).Content
    if ($content -is [byte[]]) { return [System.Text.Encoding]::UTF8.GetString($content) }
    return [string]$content
}

function New-UfwWorkDir {
    $name = [guid]::NewGuid().ToString('N')
    if (Test-UfwAdmin) {
        $work = Join-Path $env:ProgramData "UFW-Windows-update-$name"
        New-UfwDirectory $work (New-UfwDirectorySecurity $script:ProtectedSddl)
        if (-not (Test-UfwTrustedDir $work)) { throw (New-UfwError 'err.stateDir' $work) }
        return $work
    }
    $work = Join-Path ([System.IO.Path]::GetTempPath()) "ufw-update-$name"
    New-Item -ItemType Directory -Path $work | Out-Null
    return $work
}

function Test-UfwReleaseUrl([string]$Url, [string]$Kind) {
    $prefix = "$($script:RepoUrl)/releases/$Kind/"
    return ($Url.StartsWith($prefix, [System.StringComparison]::OrdinalIgnoreCase) -and $Url -notmatch '\.\.|\s|"')
}

function Get-UfwLatestRelease {
    try {
        $data = Invoke-UfwHttpJson $script:LatestApiUrl
    } catch {
        $status = 0
        try { $status = [int]$_.Exception.Response.StatusCode } catch { }
        if ($status -eq 403 -or $status -eq 429) { throw (New-UfwError 'err.rateLimit') }
        if ($status -eq 404) { throw (New-UfwError 'err.noRelease') }
        throw (New-UfwError 'err.network' $_.Exception.Message)
    }
    $version = ConvertTo-UfwVersion ([string]$data.tag_name)
    if (-not $version -or $version.Pre -or $data.draft -eq $true -or $data.prerelease -eq $true) { throw (New-UfwError 'err.noRelease') }
    if (-not (Test-UfwReleaseUrl ([string]$data.html_url) 'tag')) { throw (New-UfwError 'err.releaseInvalid') }
    return [pscustomobject]@{
        Version     = $version.Text
        Url         = [string]$data.html_url
        PublishedAt = if ($data.published_at -is [datetime]) { $data.published_at.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') } else { [string]$data.published_at }
        Assets      = @($data.assets)
    }
}

function Get-UfwCachePath { return (Join-Path (Get-UfwUserDir) 'update-cache.json') }

function Get-UfwUpdateCache {
    $data = Read-UfwJsonFile (Get-UfwCachePath)
    if (-not $data) { return $null }
    $checked = [datetime]::MinValue
    $raw = $data.checkedAt
    if ($raw -is [datetime]) { $checked = $raw.ToUniversalTime() }
    else { [void][datetime]::TryParse([string]$raw, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]'AdjustToUniversal,AssumeUniversal', [ref]$checked) }
    $latest = [string]$data.latestVersion
    if (-not (ConvertTo-UfwVersion $latest)) { $latest = '' }
    return [pscustomobject]@{ CheckedAt = $checked; LatestVersion = $latest }
}

function Save-UfwUpdateCache([string]$LatestVersion) {
    $data = [ordered]@{ checkedAt = [datetime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ'); latestVersion = $LatestVersion }
    Write-UfwTextFile (Get-UfwCachePath) (ConvertTo-Json -InputObject $data)
}

function Update-UfwCache {
    try {
        Save-UfwUpdateCache (Get-UfwLatestRelease).Version
    } catch { }
}

function Test-UfwAutoCheckAllowed {
    if ($script:Json -or $script:DryRun) { return $false }
    if ($env:UFW_NO_UPDATE_CHECK -or $env:CI) { return $false }
    try {
        if ([Console]::IsOutputRedirected -or [Console]::IsInputRedirected) { return $false }
    } catch { return $false }
    return (Get-UfwSettings).updateCheck
}

function Start-UfwBackgroundCheck {
    $script = Join-Path $script:AppRoot 'ufw.ps1'
    $exe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    Start-Process -FilePath $exe -WindowStyle Hidden -ArgumentList "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$script`" __refresh-update-cache"
}

function Invoke-UfwAutoCheck {
    try {
        if (-not (Test-UfwAutoCheckAllowed)) { return }
        $cache = Get-UfwUpdateCache
        if ($cache -and $cache.LatestVersion -and (Compare-UfwVersion $cache.LatestVersion $script:UfwVersion) -gt 0) {
            Write-UfwLine ''
            Write-UfwLine (Get-UfwText 'update.notice' $cache.LatestVersion $script:UfwVersion) 'info'
        }
        if (-not $cache -or ([datetime]::UtcNow - $cache.CheckedAt).TotalHours -ge 24) {
            Save-UfwUpdateCache $(if ($cache) { $cache.LatestVersion } else { '' })
            Start-UfwBackgroundCheck
        }
    } catch { }
}

function Get-UfwSignerName($Certificate) {
    if (-not $Certificate) { return '' }
    return $Certificate.GetNameInfo([System.Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false)
}

function Get-UfwExpectedPublisher {
    if ($script:UpdatePublisher) { return $script:UpdatePublisher }
    try {
        $own = Get-AuthenticodeSignature -LiteralPath (Join-Path $script:AppRoot 'ufw.ps1')
        if ($own.Status -eq 'Valid') { return (Get-UfwSignerName $own.SignerCertificate) }
    } catch { }
    return ''
}

function Get-UfwChecksum([string]$SumsText, [string]$FileName) {
    foreach ($line in ($SumsText -split "`r?`n")) {
        if ($line -match '^\s*([0-9a-fA-F]{64})\s+\*?(.+?)\s*$' -and $Matches[2] -ceq $FileName) { return $Matches[1].ToLowerInvariant() }
    }
    return ''
}

function Get-UfwReleaseAsset($Release, [string]$Name) {
    $asset = @($Release.Assets | Where-Object { [string]$_.name -ceq $Name }) | Select-Object -First 1
    if (-not $asset -or -not (Test-UfwReleaseUrl ([string]$asset.browser_download_url) 'download')) {
        throw (New-UfwError 'err.assetMissing' $Name)
    }
    return $asset
}

function Test-UfwInstallerFile {
    param([string]$Path, [string]$ExpectedHash, [string]$ApiDigest, [string]$ExpectedPublisher, [string]$Version)

    $actual = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
    if (-not $ExpectedHash -or $actual -cne $ExpectedHash) { throw (New-UfwError 'err.hashMismatch') }
    if ($ApiDigest -and $ApiDigest -ne "sha256:$actual") { throw (New-UfwError 'err.hashMismatch') }

    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    $signer = ''
    if ($signature.Status -eq 'Valid') { $signer = Get-UfwSignerName $signature.SignerCertificate }
    elseif ($signature.Status -ne 'NotSigned') { throw (New-UfwError 'err.signatureInvalid' $signature.Status) }
    if ($ExpectedPublisher -and $signer -cne $ExpectedPublisher) { throw (New-UfwError 'err.signaturePublisher' $ExpectedPublisher) }

    $product = ([string](Get-Item -LiteralPath $Path).VersionInfo.ProductVersion).Trim()
    if ($product -and $product -ne $Version -and $product -ne "$Version.0") { throw (New-UfwError 'err.versionMismatch' $product $Version) }
    return $signer
}

function Invoke-UfwWingetUpgrade {
    if (-not (Get-Command winget.exe -ErrorAction SilentlyContinue)) { throw (New-UfwError 'err.wingetMissing' $script:WingetId) }
    if (-not (Confirm-UfwAction (Get-UfwText 'update.confirmWinget'))) { Write-UfwLine (Get-UfwText 'aborted') 'muted'; return 0 }
    if ($script:DryRun) { Write-UfwLine "[dry-run] winget upgrade --id $($script:WingetId) --exact" 'warn'; return 0 }
    & winget.exe upgrade --id $script:WingetId --exact | Out-Host
    if ($LASTEXITCODE -ne 0) { throw (New-UfwError 'err.installerFailed' $LASTEXITCODE) }
    return 0
}

function Invoke-UfwInstallerUpdate($Release) {
    $version = $Release.Version
    $name = "UFW-Windows-Setup-v$version.exe"
    $setup = Get-UfwReleaseAsset $Release $name
    $sums = Get-UfwReleaseAsset $Release 'SHA256SUMS.txt'
    $publisher = Get-UfwExpectedPublisher

    if ($script:DryRun) { Write-UfwLine (Get-UfwText 'update.dryRun' $name) 'warn'; return 0 }
    if ($script:InstallInfo.InstallMode -ne 'CurrentUser' -and -not (Test-UfwAdmin)) { throw (New-UfwError 'err.adminRequired') }
    if (-not $publisher -and [Console]::IsInputRedirected) { throw (New-UfwError 'err.unsignedUnattended' $Release.Url) }

    $work = New-UfwWorkDir
    $lock = $null
    try {
        $setupPath = Join-Path $work $name
        Write-UfwLine (Get-UfwText 'update.downloading' $version) 'muted'
        $sumsText = Get-UfwDownloadText ([string]$sums.browser_download_url)
        Save-UfwDownload ([string]$setup.browser_download_url) $setupPath

        $lock = [System.IO.File]::Open($setupPath, 'Open', 'Read', 'Read')
        $hash = Get-UfwChecksum $sumsText $name
        $signer = Test-UfwInstallerFile -Path $setupPath -ExpectedHash $hash -ApiDigest ([string]$setup.digest) -ExpectedPublisher $publisher -Version $version

        if ($signer) { Write-UfwLine (Get-UfwText 'update.verifiedSigned' $signer) 'ok' }
        else { Write-UfwWarning (Get-UfwText 'update.verifiedUnsigned') }

        $prompt = Get-UfwText 'update.confirmInstall' $version
        $confirmed = if ($publisher) {
            Confirm-UfwAction $prompt
        } else {
            (Read-Host "$prompt $(Get-UfwText 'confirm.suffix')") -match '^(y|yes|j|ja)$'
        }
        if (-not $confirmed) { Write-UfwLine (Get-UfwText 'aborted') 'muted'; return 0 }

        $mode = if ($script:InstallInfo.InstallMode -eq 'CurrentUser') { '/CURRENTUSER' } else { '/ALLUSERS' }
        $process = Start-Process -FilePath $setupPath -ArgumentList @('/SILENT', '/SUPPRESSMSGBOXES', '/NORESTART', $mode) -Wait -PassThru
        if ($process.ExitCode -ne 0) { throw (New-UfwError 'err.installerFailed' $process.ExitCode) }
        Write-UfwLine (Get-UfwText 'update.done' $version) 'ok'
        return 0
    } finally {
        if ($lock) { $lock.Dispose() }
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Invoke-UfwUpdate([string[]]$Arguments) {
    $checkOnly = $false
    foreach ($a in $Arguments) {
        if ($a -eq '--check') { $checkOnly = $true } else { throw (New-UfwError 'err.updateUsage') }
    }
    if ($script:Json -and -not $checkOnly) { throw (New-UfwError 'err.jsonUnsupported' 'update') }

    $release = Get-UfwLatestRelease
    if (-not $script:DryRun) { try { Save-UfwUpdateCache $release.Version } catch { } }
    $available = (Compare-UfwVersion $release.Version $script:UfwVersion) -gt 0

    if ($script:Json) {
        Write-UfwJson 'update' ([ordered]@{
            currentVersion  = $script:UfwVersion
            latestVersion   = $release.Version
            updateAvailable = $available
            releaseUrl      = $release.Url
            publishedAt     = $release.PublishedAt
        })
        return 0
    }
    if (-not $available) {
        Write-UfwLine (Get-UfwText 'update.current' $script:UfwVersion) 'ok'
        return 0
    }
    Write-UfwLine (Get-UfwText 'update.available' $release.Version $script:UfwVersion) 'info'
    Write-UfwLine $release.Url 'muted'
    if ($checkOnly) { return 0 }

    $source = Get-UfwInstallSource
    if ($source -eq 'winget') { return (Invoke-UfwWingetUpgrade) }
    if ($source -eq 'manual') {
        Write-UfwLine (Get-UfwText 'update.manual')
        return 0
    }
    return (Invoke-UfwInstallerUpdate $release)
}
