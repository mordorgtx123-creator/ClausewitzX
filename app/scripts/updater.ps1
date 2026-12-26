<#
.SYNOPSIS
    Safe out-of-process updater for ClausewitzX.
.DESCRIPTION
    Waits for hoi4.exe to exit, extracts the downloaded release archive,
    verifies SHA-256 hashes of BOTH DLLs before touching the game directory,
    keeps a one-step rollback backup in %LOCALAPPDATA%\ClausewitzX\updates\backup\,
    replaces version.dll and plugins\clausewitzx_core.dll, optionally clears stale
    runtime caches (never config.json/logs/saves), and optionally relaunches hoi4.exe.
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

    $extractDir = Join-Path $DataRoot 'updates\staging\extracted'
    if (Test-Path -LiteralPath $extractDir) {
        Remove-Item -LiteralPath $extractDir -Recurse -Force
    }
    [void][IO.Directory]::CreateDirectory($extractDir)
    Expand-Archive -LiteralPath $ZipPath -DestinationPath $extractDir -Force

    $newVer = Get-ChildItem -LiteralPath $extractDir -Recurse -Filter 'version.dll' -File | Select-Object -First 1
    $newCore = Get-ChildItem -LiteralPath $extractDir -Recurse -Filter 'clausewitzx_core.dll' -File | Select-Object -First 1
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

    $dstVer     = Join-Path $GameDir 'version.dll'
    $dstPlugins = Join-Path $GameDir 'plugins'
    $dstCore    = Join-Path $dstPlugins 'clausewitzx_core.dll'
    $dstMarker  = Join-Path $dstPlugins '.clausewitzx_installed'
    $dstBak     = Join-Path $GameDir 'version.dll.bak'

    # Keep a one-step backup of the previous working DLL pair.
    $backupDir = Join-Path $DataRoot 'updates\backup'
    if (Test-Path -LiteralPath $backupDir) {
        Remove-Item -LiteralPath $backupDir -Recurse -Force
    }
    [void][IO.Directory]::CreateDirectory($backupDir)
    if (Test-Path -LiteralPath $dstVer -PathType Leaf) {
        Copy-Item -LiteralPath $dstVer -Destination (Join-Path $backupDir 'version.dll') -Force
    }
    if (Test-Path -LiteralPath $dstCore -PathType Leaf) {
        Copy-Item -LiteralPath $dstCore -Destination (Join-Path $backupDir 'clausewitzx_core.dll') -Force
    }

    # Replace DLLs with brief retry in case Windows/AV still holds the section.
    [void][IO.Directory]::CreateDirectory($dstPlugins)
    $copied = $false
    for ($i = 0; $i -lt 40; $i++) {
        try {
            Copy-Item -LiteralPath $newVer.FullName -Destination $dstVer -Force
            Copy-Item -LiteralPath $newCore.FullName -Destination $dstCore -Force
            $copied = $true
            break
        } catch {
            Start-Sleep -Milliseconds 500
        }
    }
    if (-not $copied) {
        throw 'Could not replace DLL files (locked by another process or antivirus).'
    }

    # Also refresh installed updater.ps1 if included in the archive.
    $newUpd = Get-ChildItem -LiteralPath $extractDir -Recurse -Filter 'updater.ps1' -File | Select-Object -First 1
    if ($newUpd) {
        $dstUpd = Join-Path $DataRoot 'updater.ps1'
        Copy-Item -LiteralPath $newUpd.FullName -Destination $dstUpd -Force -ErrorAction SilentlyContinue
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

    if ($RelaunchExe -and (Test-Path -LiteralPath $RelaunchExe -PathType Leaf)) {
        Start-Process -FilePath $RelaunchExe -WorkingDirectory $GameDir | Out-Null
        Write-UpdLog "Relaunched $RelaunchExe"
    }
    exit 0
} catch {
    Write-UpdLog "ERROR: $($_.Exception.Message)"
    exit 1
}
