# Windows PowerShell 5.1. All file operations run in a private mock installation.
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = Join-Path ([IO.Path]::GetTempPath()) ("ClausewitzX test " + [guid]::NewGuid().ToString('N'))
$game = Join-Path $root 'Mock game'
$release = Join-Path $root 'Release'
$scripts = Join-Path $release 'app\scripts'
$originalLocal = $env:LOCALAPPDATA
$env:LOCALAPPDATA = Join-Path $root 'Local'
$data = Join-Path $env:LOCALAPPDATA 'ClausewitzX'
$loader = Join-Path $game 'version.dll'
$core = Join-Path $game 'plugins\clausewitzx_core.dll'
$marker = Join-Path $game 'plugins\.clausewitzx_installed'
function Assert-Condition($condition, $message) {
    if (-not $condition) { throw $message }
}
function Invoke-FixtureScript([string]$name, [string[]]$options, [bool]$expectFailure = $false) {
    $log = Join-Path $root 'last-run.txt'
    $file = Join-Path $scripts $name
    $proc = Start-Process -FilePath "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -WindowStyle Hidden -PassThru -Wait -RedirectStandardOutput $log -RedirectStandardError "$log.err" -ArgumentList (@('-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',('"' + $file + '"'),'-GameDir',('"' + $game + '"')) + $options)
    $output = (Get-Content $log,"$log.err") -join [Environment]::NewLine
    if (($proc.ExitCode -ne 0) -ne $expectFailure) { throw "Unexpected exit $($proc.ExitCode) from $name. $output" }
    return $output
}
function Get-Digest($file) { return (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash }
try {
    foreach ($dir in @($game,$scripts,"$release\plugins",$data)) { [void][IO.Directory]::CreateDirectory($dir) }
    Copy-Item -LiteralPath "$PSScriptRoot\..\app\scripts\deploy.ps1","$PSScriptRoot\..\app\scripts\updater.ps1" -Destination $scripts
    # Never execute the fixture. Metadata inspection expects a valid PE.
    Copy-Item -LiteralPath "$env:SystemRoot\System32\where.exe" -Destination "$game\hoi4.exe"
    [IO.File]::WriteAllText($loader,'foreign')
    [IO.File]::WriteAllText("$release\version.dll",'loader1')
    [IO.File]::WriteAllText("$release\plugins\clausewitzx_core.dll",'core1')
    $check = Invoke-FixtureScript deploy.ps1 @('-CheckOnly')
    Assert-Condition ($check -match 'Source binaries +: FOUND' -and !(Test-Path $marker)) 'Release discovery failed'
    $null = Invoke-FixtureScript deploy.ps1 @()
    Assert-Condition ([IO.File]::ReadAllText("$loader.bak") -eq 'foreign') 'Original loader not backed up'
    $before = @((Get-Digest $loader),(Get-Digest $core),(Get-Digest $marker)) -join '|'
    [IO.File]::WriteAllText("$release\version.dll",'loader2')
    [IO.File]::WriteAllText("$release\plugins\clausewitzx_core.dll",'core2')
    foreach ($locked in @($core,$marker)) {
        $handle = [IO.File]::Open($locked,'Open','Read','Read')
        try { $output = Invoke-FixtureScript deploy.ps1 @() $true } finally { $handle.Dispose() }
        Assert-Condition ($output -match 'Rollback verified') "Missing rollback for $locked. $output"
        $after = @((Get-Digest $loader),(Get-Digest $core),(Get-Digest $marker)) -join '|'
        Assert-Condition ($before -ceq $after) 'Rollback changed installed bytes'
    }
    Write-Host 'PASS release discovery, foreign backup, locked core and marker rollback'
    $staging = Join-Path $data 'updates\staging'
    [void][IO.Directory]::CreateDirectory($staging)
    $zip = Join-Path $staging 'update.zip'
    Compress-Archive -Path "$release\*" -DestinationPath $zip
    $opts = @('-ZipPath',('"' + $zip + '"'),'-DataRoot',('"' + $data + '"'),'-ExpectedVersionSha',(Get-Digest "$release\version.dll"),'-ExpectedCoreSha',(Get-Digest "$release\plugins\clausewitzx_core.dll"),'-ExpectedZipSha')
    $null = Invoke-FixtureScript updater.ps1 ($opts + ('0' * 64)) $true
    Assert-Condition ([IO.File]::ReadAllText($loader) -eq 'loader1') 'Bad archive applied'
    $handle = [IO.File]::Open($marker,'Open','Read','Read')
    try {
        $null = Invoke-FixtureScript updater.ps1 ($opts + (Get-Digest $zip)) $true
    } finally { $handle.Dispose() }
    $after = @((Get-Digest $loader),(Get-Digest $core),(Get-Digest $marker)) -join '|'
    Assert-Condition ($before -ceq $after) 'Updater rollback changed installation'
    Assert-Condition ((Get-Content "$data\logs\updater.log" -Raw) -match 'Rollback verified') 'Updater did not verify rollback'
    Write-Host 'PASS updater rollback with a locked marker'
    $null = Invoke-FixtureScript updater.ps1 ($opts + (Get-Digest $zip))
    Assert-Condition ([IO.File]::ReadAllText($core) -eq 'core2' -and [IO.File]::ReadAllText($loader) -eq 'loader2') 'Wrong update payload'
    $saved = Get-ChildItem "$data\updates\backup" -Directory | Select-Object -First 1
    Assert-Condition ((Get-Digest "$($saved.FullName)\committed.marker") -eq (Get-Digest $marker)) 'Commit record missing'
    Assert-Condition ((Get-Digest "$($saved.FullName)\.clausewitzx_installed") -eq $before.Split('|')[2]) 'Marker backup mismatch'
    $null = Invoke-FixtureScript deploy.ps1 @('-Uninstall')
    Assert-Condition ([IO.File]::ReadAllText($loader) -eq 'foreign' -and !(Test-Path $core) -and !(Test-Path $marker)) 'Uninstall failed'
    Write-Host 'PASS rejected bad ZIP, updated both DLLs, verified backup and restored original on uninstall'
    [void][IO.Directory]::CreateDirectory("$game\plugins")
    $legacy = "$game\plugins\hoi4_turbo_core.dll"
    $legacyMarker = "$game\plugins\.hoi4_turbo_installed"
    [IO.File]::WriteAllText($legacy, 'old system')
    [IO.File]::WriteAllText($legacyMarker, "turbo-v2|$(Get-Digest $loader)|$(Get-Digest $legacy)|")
    $null = Invoke-FixtureScript deploy.ps1 @()
    Assert-Condition (!(Test-Path $legacy) -and !(Test-Path $legacyMarker) -and (Test-Path $marker)) 'Legacy upgrade failed'
    [IO.File]::WriteAllText($legacy, 'unrelated')
    $null = Invoke-FixtureScript deploy.ps1 @('-Uninstall')
    Assert-Condition ([IO.File]::ReadAllText($legacy) -eq 'unrelated') 'Untracked file removed'
    Write-Host 'PASS legacy migration and retention of untracked files'
} catch {
    if (Test-Path "$data\logs\updater.log") { Get-Content "$data\logs\updater.log" }
    throw
} finally {
    $env:LOCALAPPDATA = $originalLocal
    $full = [IO.Path]::GetFullPath($root)
    if ([IO.Path]::GetDirectoryName($full) -eq [IO.Path]::GetTempPath().TrimEnd('\') -and
        [IO.Path]::GetFileName($full) -match '^ClausewitzX test [a-f0-9]{32}$') {
        Remove-Item -LiteralPath $full -Recurse -Force
    }
}
