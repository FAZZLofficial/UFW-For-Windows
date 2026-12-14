$script:NoColor = $false
$script:Unicode = $false
$script:Json = $false
$script:Warnings = New-Object System.Collections.Generic.List[string]
$script:Messages = @{}
$script:Language = 'en'

$script:Styles = @{
    ok    = 'Green'
    err   = 'Red'
    warn  = 'DarkYellow'
    info  = 'DarkCyan'
    muted = 'DarkGray'
    deny  = 'Magenta'
}

function Get-UfwLanguages {
    $dir = Join-Path $script:AppRoot 'lang'
    return @(Get-ChildItem -LiteralPath $dir -Filter '*.json' -ErrorAction SilentlyContinue | ForEach-Object { $_.BaseName.ToLowerInvariant() } | Sort-Object)
}

function Import-UfwMessageFile([string]$Code) {
    $file = Join-Path (Join-Path $script:AppRoot 'lang') "$Code.json"
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return }
    try {
        $data = Get-Content -LiteralPath $file -Raw -Encoding UTF8 | ConvertFrom-Json
    } catch {
        return
    }
    foreach ($p in $data.PSObject.Properties) { $script:Messages[$p.Name] = [string]$p.Value }
}

function Set-UfwLanguage([string]$Code) {
    $c = ([string]$Code).ToLowerInvariant()
    if ($c -eq 'auto') { $c = [System.Globalization.CultureInfo]::CurrentUICulture.TwoLetterISOLanguageName }
    if ($c -notmatch '^[a-z]{2}$' -or (Get-UfwLanguages) -notcontains $c) { $c = 'en' }
    $script:Messages = @{}
    Import-UfwMessageFile 'en'
    if ($c -ne 'en') { Import-UfwMessageFile $c }
    $script:Language = $c
}

function Get-UfwText {
    param([string]$Key)
    $text = $script:Messages[$Key]
    if ($null -eq $text) { return $Key }
    if ($args.Count -gt 0) { return ($text -f $args) }
    return $text
}

function New-UfwError {
    param([string]$Key)
    $message = Get-UfwText $Key @args
    $ex = New-Object System.Exception($message)
    $ex.Data['UfwCode'] = ($Key -replace '^err\.', '')
    return $ex
}

function Initialize-UfwConsole([bool]$NoColorFlag, [bool]$AsciiFlag) {
    $redirected = $false
    try { $redirected = [Console]::IsOutputRedirected } catch { $redirected = $true }
    $script:NoColor = $NoColorFlag -or $redirected -or $script:Json -or -not [string]::IsNullOrEmpty($env:NO_COLOR)
    $utf = $false
    try { $utf = [Console]::OutputEncoding.CodePage -eq 65001 } catch { $utf = $false }
    $script:Unicode = -not $AsciiFlag -and -not $redirected -and [string]::IsNullOrEmpty($env:UFW_ASCII) -and ($utf -or -not [string]::IsNullOrEmpty($env:WT_SESSION))
}

function Write-UfwLine {
    param([string]$Text = '', [string]$Style = '', [switch]$NoNewline)
    if ($script:Json) { return }
    if (-not $script:NoColor -and $Style -and $script:Styles.ContainsKey($Style)) {
        Write-Host $Text -ForegroundColor $script:Styles[$Style] -NoNewline:$NoNewline
    } else {
        Write-Host $Text -NoNewline:$NoNewline
    }
}

function Write-UfwWarning([string]$Text, [string]$Tag = 'WARN') {
    if ($script:Json) { $script:Warnings.Add($Text); return }
    Write-UfwLine "[$Tag] $Text" 'warn'
}

function Get-UfwWidth {
    try {
        if (-not [Console]::IsOutputRedirected -and [Console]::WindowWidth -gt 20) { return [Console]::WindowWidth }
    } catch { }
    return 120
}

function Get-UfwRuler([int]$Length) {
    $c = if ($script:Unicode) { [string][char]0x2500 } else { '-' }
    return ($c * $Length)
}
