<#
.SYNOPSIS
    Safe out-of-process updater for ClausewitzX.
.DESCRIPTION
    Waits for hoi4.exe to exit, validates the archive against path traversal (Zip Slip),
    verifies SHA-256 hashes of BOTH DLLs before touching the game directory,
    keeps a one-step rollback backup in %LOCALAPPDATA%\ClausewitzX\updates\backup\,
    replaces version.dll and plugins\clausewitzx_core.dll atomically with rollback on error,
    optionally clears stale runtime caches (never config.json/logs/saves),
    and optionally relaunches hoi4.exe inside GameDir.
#>
[CmdletBinding()]
param(
    [int]$WaitPid = 0,
    [Parameter(Mandatory = $true)][string]$ZipPath,
    [Parameter(Mandatory = $true)][string]$GameDir,
    [Parameter(Mandatory = $true)][string]$DataRoot,
    [Parameter(Mandatory = $true)][string]$ExpectedVersionSha,
    [Parameter(Mandatory = $true)][string]$ExpectedCoreSha,
    [switch]$CleanCache,
    [string]$RelaunchExe = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$logDir  = Join-Path $DataRoot 'logs'
[void][IO.Directory]::CreateDirectory($logDir)
$logFile = Join-Path $logDir 'updater.log'

function Write-UpdLog([string]$msg) {
    $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'), $msg
    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue
}

function Sha256Upper([string]$file) {
    if (-not (Test-Path -LiteralPath $file -PathType Leaf)) { return '' }
    return (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash.ToUpperInvariant()
}

function Assert-NoReparse([string]$path) {
    if (Test-Path -LiteralPath $path) {
        $item = Get-Item -LiteralPath $path -Force
        if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
            throw "Refusing reparse point/symlink: $path"
        }
    }
}

try {
    Write-UpdLog "Updater started (WaitPid=$WaitPid, CleanCache=$CleanCache)"
    $expVer  = $ExpectedVersionSha.Trim().ToUpperInvariant()
    $expCore = $ExpectedCoreSha.Trim().ToUpperInvariant()
    if ($expVer -cnotmatch '^[A-F0-9]{64}$' -or $expCore -cnotmatch '^[A-F0-9]{64}$') {
        throw 'Invalid expected SHA-256 hash format.'
    }

    if ($WaitPid -gt 0) {
        $proc = Get-Process -Id $WaitPid -ErrorAction SilentlyContinue
        if ($proc) {
            Write-UpdLog "Waiting for hoi4.exe (PID=$WaitPid) to exit..."
            if (-not $proc.WaitForExit(60000)) {
                throw "Timed out waiting for hoi4.exe (PID=$WaitPid) to exit."
            }
        }
    }
    Start-Sleep -Milliseconds 600

    if (-not (Test-Path -LiteralPath $ZipPath -PathType Leaf)) {
        throw "Update archive missing: $ZipPath"
    }

    $dstVer     = Join-Path $GameDir 'version.dll'
    $dstPlugins = Join-Path $GameDir 'plugins'
    $dstCore    = Join-Path $dstPlugins 'clausewitzx_core.dll'
    $dstMarker  = Join-Path $dstPlugins '.clausewitzx_installed'
    $dstBak     = Join-Path $GameDir 'version.dll.bak'
    foreach ($entry in @($GameDir, $dstPlugins, $dstVer, $dstCore, $dstMarker, $dstBak)) {
        Assert-NoReparse $entry
    }

    $extractDir = Join-Path $DataRoot 'updates\staging\extracted'
    if (Test-Path -LiteralPath $extractDir) {
        Remove-Item -LiteralPath $extractDir -Recurse -Force
    }
    [void][IO.Directory]::CreateDirectory($extractDir)
    $extractRootFull = [IO.Path]::GetFullPath($extractDir).TrimEnd('\') + '\'

    # Validate archive entries against path traversal (Zip Slip) before extracting.
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive = [IO.Compression.ZipFile]::OpenRead($ZipPath)
    try {
        foreach ($e in $archive.Entries) {
            if ([string]::IsNullOrEmpty($e.FullName)) { continue }
            if ($e.FullName -match '^[\\/]' -or $e.FullName -match '^[A-Za-z]:') {
                throw "Refusing absolute path inside zip: $($e.FullName)"
            }
            $destPath = [IO.Path]::GetFullPath((Join-Path $extractDir $e.FullName))
            if (-not $destPath.StartsWith($extractRootFull, [StringComparison]::OrdinalIgnoreCase)) {
                throw "Refusing path traversal inside zip: $($e.FullName)"
            }
        }
    } finally {
        $archive.Dispose()
    }

    Expand-Archive -LiteralPath $ZipPath -DestinationPath $extractDir -Force

    # Prefer exact expected release layout first (root version.dll + plugins\clausewitzx_core.dll).
    $candVer = Join-Path $extractDir 'version.dll'
    $candCore = Join-Path $extractDir 'plugins\clausewitzx_core.dll'
    $newVer  = if (Test-Path -LiteralPath $candVer -PathType Leaf) { Get-Item -LiteralPath $candVer } else { Get-ChildItem -LiteralPath $extractDir -Recurse -Filter 'version.dll' -File | Select-Object -First 1 }
    $newCore = if (Test-Path -LiteralPath $candCore -PathType Leaf) { Get-Item -LiteralPath $candCore } else { Get-ChildItem -LiteralPath $extractDir -Recurse -Filter 'clausewitzx_core.dll' -File | Select-Object -First 1 }
    if (-not $newVer -or -not $newCore) {
        throw 'Release archive is missing version.dll or clausewitzx_core.dll.'
    }

    $gotVerSha  = Sha256Upper $newVer.FullName
    $gotCoreSha = Sha256Upper $newCore.FullName
    if ($gotVerSha -cne $expVer) {
        throw "version.dll SHA-256 mismatch (expected $expVer, got $gotVerSha)."
    }
    if ($gotCoreSha -cne $expCore) {
        throw "clausewitzx_core.dll SHA-256 mismatch (expected $expCore, got $gotCoreSha)."
    }

    # Keep a one-step backup of the previous working DLL pair.
    $backupDir = Join-Path $DataRoot 'updates\backup'
    if (Test-Path -LiteralPath $backupDir) {
        Remove-Item -LiteralPath $backupDir -Recurse -Force
    }
    [void][IO.Directory]::CreateDirectory($backupDir)
    $hadOldVer  = Test-Path -LiteralPath $dstVer -PathType Leaf
    $hadOldCore = Test-Path -LiteralPath $dstCore -PathType Leaf
    if ($hadOldVer)  { Copy-Item -LiteralPath $dstVer  -Destination (Join-Path $backupDir 'version.dll') -Force }
    if ($hadOldCore) { Copy-Item -LiteralPath $dstCore -Destination (Join-Path $backupDir 'clausewitzx_core.dll') -Force }

    # Replace DLLs with brief retry and automatic rollback on partial failure.
    [void][IO.Directory]::CreateDirectory($dstPlugins)
    $copied = $false
    for ($i = 0; $i -lt 40; $i++) {
        try {
            Copy-Item -LiteralPath $newVer.FullName  -Destination $dstVer  -Force
            Copy-Item -LiteralPath $newCore.FullName -Destination $dstCore -Force
            $copied = $true
            break
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $copied) {
        if ($hadOldVer)  { Copy-Item -LiteralPath (Join-Path $backupDir 'version.dll') -Destination $dstVer -Force -ErrorAction SilentlyContinue }
        if ($hadOldCore) { Copy-Item -LiteralPath (Join-Path $backupDir 'clausewitzx_core.dll') -Destination $dstCore -Force -ErrorAction SilentlyContinue }
        throw 'Could not replace DLL files (locked by another process or antivirus). Rolled back.'
    }

    # Also refresh installed updater.ps1 if included in the archive.
    $candUpd = Join-Path $extractDir 'app\scripts\updater.ps1'
    $newUpd  = if (Test-Path -LiteralPath $candUpd -PathType Leaf) { Get-Item -LiteralPath $candUpd } else { Get-ChildItem -LiteralPath $extractDir -Recurse -Filter 'updater.ps1' -File | Select-Object -First 1 }
    if ($newUpd) {
        Copy-Item -LiteralPath $newUpd.FullName -Destination (Join-Path $DataRoot 'updater.ps1') -Force -ErrorAction SilentlyContinue
    }

    $bakSha = Sha256Upper $dstBak
    $marker = "clausewitzx-v1|$(Sha256Upper $dstVer)|$(Sha256Upper $dstCore)|$bakSha"
    [IO.File]::WriteAllText($dstMarker, $marker)

    if ($CleanCache) {
        $sigCache = Join-Path $DataRoot 'cache\sig_cache.bin'
        if (Test-Path -LiteralPath $sigCache -PathType Leaf) {
            Remove-Item -LiteralPath $sigCache -Force -ErrorAction SilentlyContinue
        }
        $bootCache = Join-Path $DataRoot 'boot_cache'
        if (Test-Path -LiteralPath $bootCache -PathType Container) {
            Get-ChildItem -LiteralPath $bootCache -Force | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
        }
        Write-UpdLog 'Cleared stale runtime cache (sig_cache.bin, boot_cache/).'
    }

    # Always clean staging directory (config.json, logs, bench, saves untouched).
    $stagingDir = Join-Path $DataRoot 'updates\staging'
    if (Test-Path -LiteralPath $stagingDir -PathType Container) {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    Write-UpdLog "Update applied successfully (version.dll=$gotVerSha, clausewitzx_core.dll=$gotCoreSha)."

    # Only relaunch hoi4.exe located directly inside GameDir.
    if ($RelaunchExe -and (Test-Path -LiteralPath $RelaunchExe -PathType Leaf)) {
        $expectedExe = [IO.Path]::GetFullPath((Join-Path $GameDir 'hoi4.exe'))
        $actualExe   = [IO.Path]::GetFullPath($RelaunchExe)
        if ($actualExe -ieq $expectedExe) {
            Start-Process -FilePath $actualExe -WorkingDirectory $GameDir | Out-Null
            Write-UpdLog "Relaunched $actualExe"
        } else {
            Write-UpdLog "Refused unexpected RelaunchExe path: $actualExe"
        }
    }
    exit 0
} catch {
    Write-UpdLog "ERROR: $($_.Exception.Message)"
    exit 1
}
