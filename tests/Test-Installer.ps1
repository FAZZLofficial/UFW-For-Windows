#Requires -Version 5.1
$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true') { Write-Host 'Skipped: runs on CI machines only.'; exit 0 }

$root = Split-Path -Parent $PSScriptRoot
$version = (Get-Content (Join-Path $root 'VERSION') -TotalCount 1).Trim()
$setup = Join-Path $root "dist\UFW-Windows-Setup-v$version.exe"
$env:UFW_NO_UPDATE_CHECK = '1'

$state = Join-Path $env:ProgramData 'UFW-Windows'
New-Item -ItemType Directory -Path $state -Force | Out-Null
& icacls.exe $state /grant '*S-1-5-32-545:(OI)(CI)M' /Q | Out-Null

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
    }
    if ([Environment]::GetEnvironmentVariable('Path', $scope) -notlike "*$target*") { throw "$scope PATH not updated." }

    if ($mode -eq '/ALLUSERS') {
        $acl = Get-Acl -LiteralPath $state
        $writable = @($acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]) | Where-Object {
            $_.IdentityReference.Value -eq 'S-1-5-32-545' -and ($_.FileSystemRights -band [System.Security.AccessControl.FileSystemRights]::WriteData) })
        if (-not $acl.AreAccessRulesProtected -or $writable.Count) { throw 'State folder is still writable by users.' }
        Write-Host 'PASS state folder is protected'
    }

    $p = Start-Process -FilePath "$target\unins000.exe" -ArgumentList '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART' -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "Uninstall $mode failed with $($p.ExitCode)." }
    Start-Sleep -Seconds 5
    if (Test-Path "$target\ufw.ps1") { throw "Files left behind after uninstall ($mode)." }
    if ([Environment]::GetEnvironmentVariable('Path', $scope) -like "*$target*") { throw "$scope PATH not cleaned." }
    Write-Host "PASS $mode install, upgrade, uninstall"
}
