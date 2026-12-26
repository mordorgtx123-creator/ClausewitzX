<#
.SYNOPSIS
    Safe installer / uninstaller / diagnostics tool for ClausewitzX.
.DESCRIPTION
    Auto-detects the Hearts of Iron IV installation from Steam (unless -GameDir is passed),
    verifies hoi4.exe version, Authenticode signature, and SHA-256 hash, checks DLL integrity,
    and safely backs up any third-party version.dll before installing.
    -CheckOnly never modifies files on disk.
    Runtime logs, configs, caches, dumps, and CSV recordings live in %LOCALAPPDATA%\ClausewitzX\.
#>
[CmdletBinding()]
param(
    [string]$GameDir = '',
    [switch]$Uninstall,
    [switch]$CheckOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Tested reference build (0-RVA signatures adapt dynamically to other 1.20.x x64 builds).
$TestedVersionLabel = 'Operation Postern v1.20.2.0.25c1 (1ca0)'
$TestedExeSha256    = '7C0BE4EABF7DFF4B9F0196850587325668F383180AE27A6D50623CE307683ECF'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot  = if (Test-Path -LiteralPath (Join-Path $ScriptDir '..\..\app\CMakeLists.txt')) {
    (Resolve-Path (Join-Path $ScriptDir '..\..')).Path
} else {
    $ScriptDir
}

# Support both source-tree builds (build\) and packaged release archives (files beside script).
if (Test-Path -LiteralPath (Join-Path $RepoRoot 'build\plugins\clausewitzx_core.dll') -PathType Leaf) {
    $BinRoot = Join-Path $RepoRoot 'build'
} elseif (Test-Path -LiteralPath (Join-Path $ScriptDir 'plugins\clausewitzx_core.dll') -PathType Leaf) {
    $BinRoot = $ScriptDir
} elseif (Test-Path -LiteralPath (Join-Path $RepoRoot 'plugins\clausewitzx_core.dll') -PathType Leaf) {
    $BinRoot = $RepoRoot
} else {
    $BinRoot = Join-Path $RepoRoot 'build'
}

$SrcVersionDll = Join-Path $BinRoot 'version.dll'
$SrcCoreDll    = Join-Path $BinRoot 'plugins\clausewitzx_core.dll'
$DataRoot      = Join-Path $env:LOCALAPPDATA 'ClausewitzX'

function Find-Hoi4Directory {
    $candidates = New-Object System.Collections.Generic.List[string]
    foreach ($regPath in @(
        'HKLM:\SOFTWARE\WOW6432Node\Valve\Steam',
        'HKLM:\SOFTWARE\Valve\Steam',
        'HKCU:\Software\Valve\Steam'
    )) {
        if (-not (Test-Path -LiteralPath $regPath)) { continue }
        $props = Get-ItemProperty -LiteralPath $regPath -ErrorAction SilentlyContinue
        if ($null -eq $props) { continue }
        foreach ($propName in @('InstallPath', 'SteamPath')) {
            $prop = $props.PSObject.Properties[$propName]
            if ($null -eq $prop -or -not $prop.Value) { continue }
            $steamRoot = ([string]$prop.Value -replace '/', '\').TrimEnd('\')
            $candidates.Add((Join-Path $steamRoot 'steamapps\common\Hearts of Iron IV'))
            $vdf = Join-Path $steamRoot 'steamapps\libraryfolders.vdf'
            if (Test-Path -LiteralPath $vdf -PathType Leaf) {
                try {
                    $content = [IO.File]::ReadAllText($vdf)
                    foreach ($m in [regex]::Matches($content, '"path"\s+"([^"]+)"')) {
                        $lib = $m.Groups[1].Value -replace '\\\\', '\'
                        $candidates.Add((Join-Path $lib 'steamapps\common\Hearts of Iron IV'))
                    }
                } catch { }
            }
        }
    }
    foreach ($dir in ($candidates | Select-Object -Unique)) {
        if ($dir -and (Test-Path -LiteralPath (Join-Path $dir 'hoi4.exe') -PathType Leaf)) {
            return $dir
        }
    }
    return ''
}

function Test-OwnedPair([string]$marker, [string]$loader, [string]$core, [string]$backup, [string]$prefix) {
    if ($loader -cnotmatch '^[A-F0-9]{64}$' -or $core -cnotmatch '^[A-F0-9]{64}$') { return $false }
    if ($backup -and $backup -cnotmatch '^[A-F0-9]{64}$') { return $false }
    return $marker -ceq "$prefix|$loader|$core|$backup"
}

function ExistingHash([string]$file) {
    if (Test-Path -LiteralPath $file -PathType Leaf) {
        return (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    }
    return ''
}

if (-not $GameDir) {
    $GameDir = Find-Hoi4Directory
    if (-not $GameDir) {
        if ([Environment]::UserInteractive -and -not $CheckOnly) {
            $entered = Read-Host 'Steam auto-detect did not find Hearts of Iron IV. Enter path to folder with hoi4.exe'
            if ($entered) { $GameDir = $entered }
        }
        if (-not $GameDir) {
            throw 'Could not auto-detect Hearts of Iron IV. Pass -GameDir "C:\Path\To\Hearts of Iron IV" or drag the folder onto install.cmd.'
        }
    }
}
$GameDir = $GameDir.Trim().Trim('"').TrimEnd('\', '/')

$ExePath          = Join-Path $GameDir 'hoi4.exe'
$LauncherSettings = Join-Path $GameDir 'launcher-settings.json'
$DstVersion       = Join-Path $GameDir 'version.dll'
$DstBak           = Join-Path $GameDir 'version.dll.bak'
$DstPlugins       = Join-Path $GameDir 'plugins'
$DstCore          = Join-Path $DstPlugins 'clausewitzx_core.dll'
$MarkerPath       = Join-Path $DstPlugins '.clausewitzx_installed'
$LegacyCore       = Join-Path $DstPlugins 'hoi4_turbo_core.dll'
$LegacyMarker     = Join-Path $DstPlugins '.hoi4_turbo_installed'

Write-Host '=== ClausewitzX Installer ===' -ForegroundColor Cyan
Write-Host "GameDir  : $GameDir"
Write-Host "Mode     : $(if ($Uninstall) { 'UNINSTALL' } elseif ($CheckOnly) { 'CHECK ONLY' } else { 'INSTALL' })"
Write-Host "DataRoot : $DataRoot"

if (-not (Test-Path -LiteralPath $GameDir -PathType Container)) {
    throw "Target directory does not exist: $GameDir"
}
if (-not (Test-Path -LiteralPath $ExePath -PathType Leaf)) {
    throw "hoi4.exe not found in: $GameDir"
}

# Refuse reparse points / symlinks on target paths.
foreach ($entry in @($GameDir, $DstPlugins, $DstVersion, $DstCore, $DstBak, $MarkerPath, $LegacyCore, $LegacyMarker)) {
    if (Test-Path -LiteralPath $entry) {
        $item = Get-Item -LiteralPath $entry -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Linked/reparse path refused: $entry"
        }
        if ($item.PSIsContainer -ne ($entry -in @($GameDir, $DstPlugins))) {
            throw "Unexpected file type: $entry"
        }
    }
}

# Inspect hoi4.exe metadata, signature, and SHA-256 hash.
$vi = (Get-Item -LiteralPath $ExePath).VersionInfo
$sig = Get-AuthenticodeSignature -LiteralPath $ExePath
$exeHash = ExistingHash $ExePath
$gameVerText = ''
if (Test-Path -LiteralPath $LauncherSettings -PathType Leaf) {
    try {
        $ls = Get-Content -LiteralPath $LauncherSettings -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($ls.version) { $gameVerText = [string]$ls.version }
    } catch { }
}
if ($gameVerText) {
    Write-Host "Game Version         : $gameVerText"
}
Write-Host ("hoi4.exe FileVersion : {0} (ProductVersion: {1})" -f $vi.FileVersion, $vi.ProductVersion)
Write-Host ("hoi4.exe Signature   : {0}" -f $sig.Status)
Write-Host ("hoi4.exe SHA-256     : {0}" -f $exeHash)
if ($exeHash -ceq $TestedExeSha256) {
    Write-Host ("Compatibility        : [MATCH] Tested reference build ($TestedVersionLabel)" ) -ForegroundColor Green
} else {
    Write-Host ("Compatibility        : [INFO] Different build than $TestedVersionLabel; 0-RVA signatures resolve dynamically at launch.") -ForegroundColor Yellow
}
if ($sig.Status -ne 'Valid') {
    Write-Warning "hoi4.exe Authenticode signature status is '$($sig.Status)'. Verify your game files if unexpected."
}

$loader     = ExistingHash $DstVersion
$core       = ExistingHash $DstCore
$backup     = ExistingHash $DstBak
$marked     = Test-Path -LiteralPath $MarkerPath -PathType Leaf
$owned      = $marked -and (Test-OwnedPair ([IO.File]::ReadAllText($MarkerPath).Trim()) $loader $core $backup 'clausewitzx-v1')
$legCore    = ExistingHash $LegacyCore
$legMarked  = Test-Path -LiteralPath $LegacyMarker -PathType Leaf
$ownedLeg   = $legMarked -and (Test-OwnedPair ([IO.File]::ReadAllText($LegacyMarker).Trim()) $loader $legCore $backup 'turbo-v2')

if ($CheckOnly) {
    Write-Host "Source binaries      : $(if ((Test-Path -LiteralPath $SrcVersionDll) -and (Test-Path -LiteralPath $SrcCoreDll)) { 'FOUND' } else { 'NOT FOUND' }) ($BinRoot)"
    if (Test-Path -LiteralPath $SrcVersionDll -PathType Leaf) {
        Write-Host ("  version.dll        : {0}" -f (ExistingHash $SrcVersionDll))
    }
    if (Test-Path -LiteralPath $SrcCoreDll -PathType Leaf) {
        Write-Host ("  clausewitzx_core   : {0}" -f (ExistingHash $SrcCoreDll))
    }
    Write-Host "Installed (current)  : $owned"
    if ($ownedLeg) {
        Write-Host "Installed (legacy)   : True (hoi4_turbo_core.dll will be replaced cleanly on install)" -ForegroundColor Yellow
    }
    Write-Host "Installed version.dll: $(if ($loader) { $loader } else { 'none' })"
    Write-Host "Installed core DLL   : $(if ($core) { $core } elseif ($legCore) { "legacy $legCore" } else { 'none' })"
    Write-Host "Third-party backup   : $(if ($backup) { $backup } else { 'none' })"
    Write-Host 'Write access not tested in -CheckOnly mode.'
    return
}

if (-not $owned -and -not $ownedLeg -and ($Uninstall -or $marked -or $core -or $backup -or $legMarked -or $legCore)) {
    throw 'Missing or mismatched installation marker, existing core DLL, or untracked version.dll.bak. Files retained.'
}
if ([Diagnostics.Process]::GetProcessesByName('hoi4').Length -gt 0) {
    throw 'Close Hearts of Iron IV (hoi4.exe) first.'
}

# Verify write permissions (give clear advice for Program Files).
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$canWrite = $false
try {
    $probe = Join-Path $GameDir ('.cx_write_probe_' + [guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllText($probe, 'ok')
    Remove-Item -LiteralPath $probe -Force
    $canWrite = $true
} catch {
    $canWrite = $false
}
if (-not $canWrite) {
    if ($GameDir -match 'Program Files' -and -not $isAdmin) {
        Write-Warning "No write access to '$GameDir'. Run this installer as Administrator for Program Files directories."
    } else {
        Write-Warning "No write access to '$GameDir'."
    }
    throw "Cannot proceed without write permission to $GameDir"
}
Write-Host 'Write permission     : OK' -ForegroundColor Green

$existingForeign = (-not $owned) -and (-not $ownedLeg) -and [bool]$loader
if ((ExistingHash $DstVersion) -cne $loader -or
    (ExistingHash $DstCore) -cne $core -or
    (ExistingHash $DstBak) -cne $backup -or
    (ExistingHash $LegacyCore) -cne $legCore) {
    throw 'Destination changed during verification. Files retained.'
}

if ($Uninstall) {
    foreach ($f in @($DstCore, $MarkerPath, $LegacyCore, $LegacyMarker, $DstVersion)) {
        if (Test-Path -LiteralPath $f -PathType Leaf) {
            Remove-Item -LiteralPath $f -Force
            Write-Host "Removed: $f"
        }
    }
    if (Test-Path -LiteralPath $DstBak -PathType Leaf) {
        Move-Item -LiteralPath $DstBak -Destination $DstVersion -Force
        Write-Host "Restored backup: $DstBak -> $DstVersion" -ForegroundColor Green
    }
    if ((Test-Path -LiteralPath $DstPlugins -PathType Container) -and
        ((Get-ChildItem -LiteralPath $DstPlugins -Force | Measure-Object).Count -eq 0)) {
        Remove-Item -LiteralPath $DstPlugins -Force
    }
    $installedUpd = Join-Path $DataRoot 'updater.ps1'
    if (Test-Path -LiteralPath $installedUpd -PathType Leaf) {
        Remove-Item -LiteralPath $installedUpd -Force -ErrorAction SilentlyContinue
    }
    Write-Host "Uninstall complete. User settings/logs retained at: $DataRoot" -ForegroundColor Green
    exit 0
}

# INSTALL / UPGRADE
if (-not (Test-Path -LiteralPath $SrcVersionDll -PathType Leaf) -or
    -not (Test-Path -LiteralPath $SrcCoreDll -PathType Leaf)) {
    throw "Release binaries missing in $BinRoot. Build the project or extract the full release archive first."
}

$srcVerHash  = ExistingHash $SrcVersionDll
$srcCoreHash = ExistingHash $SrcCoreDll

if ($existingForeign -and -not (Test-Path -LiteralPath $DstBak -PathType Leaf)) {
    [IO.File]::Copy($DstVersion, $DstBak, $false)
    if ((ExistingHash $DstBak) -cne $loader) {
        throw 'Backup hash mismatch. Existing version.dll retained.'
    }
    Write-Host "Backed up third-party version.dll -> $DstBak" -ForegroundColor Yellow
}

[void][IO.Directory]::CreateDirectory($DstPlugins)
if ($ownedLeg) {
    Remove-Item -LiteralPath $LegacyCore -Force -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $LegacyMarker -Force -ErrorAction SilentlyContinue
    Write-Host 'Replaced previous hoi4_turbo_core.dll installation.' -ForegroundColor Yellow
}

Copy-Item -LiteralPath $SrcVersionDll -Destination $DstVersion -Force
Copy-Item -LiteralPath $SrcCoreDll    -Destination $DstCore    -Force

$newVerHash  = ExistingHash $DstVersion
$newCoreHash = ExistingHash $DstCore
$newBakHash  = ExistingHash $DstBak
if ($newVerHash -cne $srcVerHash -or $newCoreHash -cne $srcCoreHash) {
    throw 'Post-copy SHA-256 verification failed! Check disk space and antivirus exclusions.'
}

$installedMarker = "clausewitzx-v1|$newVerHash|$newCoreHash|$newBakHash"
[IO.File]::WriteAllText($MarkerPath, $installedMarker)

# Copy updater.ps1 into %LOCALAPPDATA%\ClausewitzX so in-game updates work even after removing the extracted zip.
$SrcUpdater = Join-Path $ScriptDir 'updater.ps1'
if (Test-Path -LiteralPath $SrcUpdater -PathType Leaf) {
    [void][IO.Directory]::CreateDirectory($DataRoot)
    Copy-Item -LiteralPath $SrcUpdater -Destination (Join-Path $DataRoot 'updater.ps1') -Force
}

Write-Host "Installed: $DstVersion ($newVerHash)" -ForegroundColor Green
Write-Host "Installed: $DstCore ($newCoreHash)" -ForegroundColor Green
Write-Host "Logs/config/cache: $DataRoot" -ForegroundColor Cyan
Write-Host 'Done! Launch Hearts of Iron IV and press Insert or F8 in-game to open ClausewitzX.' -ForegroundColor Green
