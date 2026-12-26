<#
.SYNOPSIS
    Safe out-of-process updater for ClausewitzX.
.DESCRIPTION
    Waits for hoi4.exe to exit, validates the archive against path traversal (Zip Slip),
    verifies SHA-256 hashes of BOTH DLLs before touching the game directory,
    keeps a one-step rollback backup in %LOCALAPPDATA%\ClausewitzX\updates\backup\,
    replaces version.dll and plugins\clausewitzx_core.dll with verified rollback on error,
    optionally clears stale runtime caches (never config.json/logs/saves),
    and optionally relaunches hoi4.exe inside GameDir.
#>
[CmdletBinding(DefaultParameterSetName='Update')]
param(
    [Parameter(Mandatory = $true, ParameterSetName='Library')][switch]$LibraryOnly,
    [int]$WaitPid = 0,
    [Parameter(Mandatory = $true, ParameterSetName='Update')][string]$ZipPath,
    [Parameter(Mandatory = $true)][string]$GameDir,
    [Parameter(Mandatory = $true)][string]$DataRoot,
    [Parameter(Mandatory = $true, ParameterSetName='Update')][string]$ExpectedVersionSha,
    [Parameter(Mandatory = $true, ParameterSetName='Update')][string]$ExpectedCoreSha,
    [string]$ExpectedZipSha = '',
    [switch]$CleanCache,
    [string]$RelaunchExe = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The host can inherit a PowerShell 7 module path while launching Windows PowerShell.
if ($PSVersionTable.PSEdition -eq 'Desktop') {
    Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Utility" -Scope Local
    Import-Module "$PSHOME\Modules\Microsoft.PowerShell.Archive" -Scope Local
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

# Publish one fully written file on the destination volume. The independent
# transaction snapshot remains available until all files have been checked.
function Publish-VerifiedFile([string]$source, [string]$target, [string]$hash, [int]$attempts) {
    $temp = "$target.cx-$([guid]::NewGuid().ToString('N'))"
    try {
        [IO.File]::Copy($source, $temp, $false)
        if ((Sha256Upper $temp) -cne $hash) { throw "Staged hash mismatch: $target" }
        for ($n = 1; $n -le $attempts; $n++) {
            try {
                if ([IO.File]::Exists($target)) {
                    [IO.File]::Replace($temp, $target, "$temp.old")
                } else {
                    [IO.File]::Move($temp, $target)
                }
                break
            } catch [IO.IOException] {
                if ($n -eq $attempts -or -not [IO.File]::Exists($temp)) { throw }
                Start-Sleep -Milliseconds 500
            }
        }
        if ((Sha256Upper $target) -cne $hash) { throw "Installed hash mismatch: $target" }
    } finally {
        Remove-Item -LiteralPath $temp,"$temp.old" -Force -ErrorAction SilentlyContinue
    }
}

function Install-ClausewitzFiles {
    param([string]$LoaderSource, [string]$CoreSource, [string]$LoaderHash, [string]$CoreHash,
          [switch]$ForeignLoader, [switch]$KeepBackup, [switch]$ReplaceLegacy)
    $plugins = Join-Path $GameDir 'plugins'
    $loaderPath = Join-Path $GameDir 'version.dll'
    $backupPath = Join-Path $GameDir 'version.dll.bak'
    $corePath = Join-Path $plugins 'clausewitzx_core.dll'
    $markerPath = Join-Path $plugins '.clausewitzx_installed'
    $stateDir = if ($KeepBackup) { 'updates\backup' } else { 'updates\transactions' }
    $work = Join-Path $DataRoot $stateDir
    foreach ($dir in @($GameDir, $plugins, $DataRoot, (Join-Path $DataRoot 'updates'), $work)) {
        Assert-NoReparse $dir
    }
    [void][IO.Directory]::CreateDirectory($plugins)
    $snapshot = Join-Path $work ([guid]::NewGuid().ToString('N'))
    [void][IO.Directory]::CreateDirectory($snapshot)
    $targets = @($loaderPath, $corePath, $markerPath)
    if ($ForeignLoader) { $targets += $backupPath }
    if ($ReplaceLegacy) {
        $targets += (Join-Path $plugins 'hoi4_turbo_core.dll'), (Join-Path $plugins '.hoi4_turbo_installed')
    }
    $original = @{}
    $saved = @{}
    $attempts = if ($KeepBackup) { 40 } else { 1 }
    $discard = $true
    try {
        foreach ($target in $targets) {
            Assert-NoReparse $target
            if (Test-Path -LiteralPath $target -PathType Container) { throw "File expected: $target" }
            $original[$target] = Sha256Upper $target
            if ($original[$target]) {
                $saved[$target] = Join-Path $snapshot ([IO.Path]::GetFileName($target))
                [IO.File]::Copy($target, $saved[$target], $false)
                if ((Sha256Upper $saved[$target]) -cne $original[$target]) { throw "Snapshot mismatch: $target" }
            }
        }
        if ($ForeignLoader -and $original[$backupPath]) { throw 'Backup already exists.' }
        $backupHash = if ($ForeignLoader) { $original[$loaderPath] } else { Sha256Upper $backupPath }
        $newMarker = Join-Path $snapshot 'new.marker'
        [IO.File]::WriteAllText($newMarker, "clausewitzx-v1|$LoaderHash|$CoreHash|$backupHash")
        $markerHash = Sha256Upper $newMarker
        try {
            if ($ForeignLoader) {
                Publish-VerifiedFile $saved[$loaderPath] $backupPath $backupHash 1
            }
            Publish-VerifiedFile $LoaderSource $loaderPath $LoaderHash $attempts
            Publish-VerifiedFile $CoreSource $corePath $CoreHash $attempts
            Publish-VerifiedFile $newMarker $markerPath $markerHash 1
            if ($ReplaceLegacy) {
                Remove-Item -LiteralPath (Join-Path $plugins 'hoi4_turbo_core.dll') -Force
                Remove-Item -LiteralPath (Join-Path $plugins '.hoi4_turbo_installed') -Force
            }
            if ($KeepBackup) {
                [IO.File]::Move($newMarker, (Join-Path $snapshot 'committed.marker'))
                $discard = $false
            }
        } catch {
            $cause = $_.Exception.Message
            $errors = @()
            foreach ($target in $targets) {
                try {
                    if ((Sha256Upper $target) -ceq $original[$target]) { continue }
                    if ($original[$target]) {
                        Publish-VerifiedFile $saved[$target] $target $original[$target] 1
                    } else {
                        Remove-Item -LiteralPath $target -Force
                    }
                    if ((Sha256Upper $target) -cne $original[$target]) { throw "Rollback mismatch: $target" }
                } catch { $errors += $_.Exception.Message }
            }
            if ($errors.Count) {
                $discard = $false
                throw "Install failed ($cause). Rollback FAILED. Backup: $snapshot. $($errors -join ' / ')"
            }
            throw "Install failed ($cause). Rollback verified."
        }
    } finally {
        if ($discard) {
            # Only known files in this transaction's private directory.
            foreach ($file in $saved.Values) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue }
            Remove-Item -LiteralPath (Join-Path $snapshot 'new.marker') -Force -ErrorAction SilentlyContinue
            try { [IO.Directory]::Delete($snapshot, $false) } catch { }
        }
    }
}

if ($LibraryOnly) { return }

$logDir  = Join-Path $DataRoot 'logs'
[void][IO.Directory]::CreateDirectory($logDir)
$logFile = Join-Path $logDir 'updater.log'

function Write-UpdLog([string]$msg) {
    $line = '[{0}] {1}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'), $msg
    Add-Content -LiteralPath $logFile -Value $line -Encoding UTF8 -ErrorAction SilentlyContinue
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
    if ($ExpectedZipSha) {
        $expZip = $ExpectedZipSha.Trim().ToUpperInvariant()
        if ($expZip -cnotmatch '^[A-F0-9]{64}$') {
            throw 'Invalid expected zip SHA-256 hash format.'
        }
        $gotZipSha = Sha256Upper $ZipPath
        if ($gotZipSha -cne $expZip) {
            throw "Update archive SHA-256 mismatch (expected $expZip, got $gotZipSha)."
        }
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

    Install-ClausewitzFiles -LoaderSource $newVer.FullName -CoreSource $newCore.FullName `
        -LoaderHash $expVer -CoreHash $expCore -KeepBackup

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
