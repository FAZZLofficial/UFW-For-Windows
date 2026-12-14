#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { Write-Host 'Skipped: runs on CI machines only.'; exit 0 }

$root = Split-Path -Parent $PSScriptRoot
$version = (Get-Content (Join-Path $root 'VERSION') -TotalCount 1).Trim()
$setup = Join-Path $root "dist\UFW-Windows-Setup-v$version.exe"
$env:UFW_NO_UPDATE_CHECK = '1'

$state = Join-Path $env:ProgramData 'UFW-Windows'
New-Item -ItemType Directory -Path $state -Force | Out-Null
& icacls.exe $state /grant '*S-1-5-32-545:(OI)(CI)M' '*S-1-1-0:(OI)(CI)F' /Q | Out-Null

function Assert-ProtectedState {
    $sid = [System.Security.Principal.SecurityIdentifier]
    $acl = Get-Acl -LiteralPath $state
    $admins = 'S-1-5-18', 'S-1-5-32-544'
    $loose = @($acl.GetAccessRules($true, $true, $sid) | Where-Object {
        $_.IdentityReference.Value -notin $admins -and (([int]$_.FileSystemRights) -band (-bnot 0x1200A9)) })
    if ($acl.GetOwner($sid).Value -notin $admins -or -not $acl.AreAccessRulesProtected -or $loose.Count) {
        throw 'State folder is not protected.'
    }
}
$marker = Join-Path $state 'marker.txt'

foreach ($mode in @('/CURRENTUSER', '/ALLUSERS')) {
    $target = Join-Path $env:RUNNER_TEMP ("ufw" + $mode.TrimStart('/'))
    $scope = if ($mode -eq '/ALLUSERS') { 'Machine' } else { 'User' }
    $arguments = '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', $mode, "/DIR=`"$target`""
    foreach ($source in @('/SOURCE=winget', '')) {
        $p = Start-Process -FilePath $setup -ArgumentList (@($arguments) + @($source) | Where-Object { $_ }) -Wait -PassThru
        if ($p.ExitCode -ne 0) { throw "Setup $mode failed with $($p.ExitCode)." }
        $out = & "$target\ufw.cmd" --json version | ConvertFrom-Json
        $expected = if ($source) { 'winget' } else { 'setup' }
        if ($out.data.version -ne $version -or $out.data.installSource -ne $expected) { throw "Unexpected version output: $($out | ConvertTo-Json -Depth 5)" }
        if ($mode -eq '/ALLUSERS' -and $source) { Assert-ProtectedState; Set-Content -LiteralPath $marker -Value 'kept' }
    }
    if ([Environment]::GetEnvironmentVariable('Path', $scope) -notlike "*$target*") { throw "$scope PATH not updated." }

    if ($mode -eq '/ALLUSERS') {
        Assert-ProtectedState
        if (-not (Test-Path -LiteralPath $marker)) { throw 'The upgrade replaced a trusted state folder.' }
        & icacls.exe $state /grant '*S-1-1-0:(OI)(CI)F' /Q | Out-Null
        & pwsh -NoProfile -ExecutionPolicy Bypass -File "$target\ufw.ps1" __secure-state
        if ($LASTEXITCODE -ne 0) { throw 'Securing the state folder failed under PowerShell 7.' }
        Assert-ProtectedState
        if (-not (Get-Item -Path "$state.untrusted-*")) { throw 'The untrusted folder was not moved aside.' }
        Write-Host 'PASS state folder is protected'
        foreach ($shell in 'powershell', 'pwsh') {
            & $shell -NoProfile -ExecutionPolicy Bypass -Command "`$env:UFW_SKIP_MAIN = '1'; . '$target\ufw.ps1'; `$w = New-UfwWorkDir; `$ok = Test-UfwTrustedDir `$w; Remove-Item -LiteralPath `$w -Recurse -Force; if (-not `$ok) { exit 1 }"
            if ($LASTEXITCODE -ne 0) { throw "Protected update folder failed under $shell." }
        }
        Write-Host 'PASS update folder is protected'
    }

    $p = Start-Process -FilePath "$target\unins000.exe" -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Uninstall $mode failed with $($p.ExitCode)." }
    Start-Sleep -Seconds 5
    if (Test-Path "$target\ufw.ps1") { throw "Files left behind after uninstall ($mode)." }
    if ([Environment]::GetEnvironmentVariable('Path', $scope) -like "*$target*") { throw "$scope PATH not cleaned." }
    Write-Host "PASS $mode install, upgrade, uninstall"
}
