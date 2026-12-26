<#
.SYNOPSIS
    ECDSA P-256 (SHA-256) key generator, signer, and verifier for ClausewitzX manifest.json.
.DESCRIPTION
    Uses built-in Windows CNG (BCrypt/ECDsaCng) with zero external dependencies.
    Stores private key strictly outside the repository by default:
      %USERPROFILE%\.clausewitzx-keys\release_ecdsa_p256_private.key
    Writes raw 64-byte IEEE P1363 (r || s) signature to <ManifestPath>.sig,
    matching Windows BCryptVerifySignature(BCRYPT_ECDSA_P256_ALGORITHM) directly.
.EXAMPLE
    .\sign_manifest.ps1 -GenerateKey
.EXAMPLE
    .\sign_manifest.ps1 -ManifestPath .\manifest.json
.EXAMPLE
    .\sign_manifest.ps1 -ManifestPath .\manifest.json -VerifyOnly
#>
[CmdletBinding(DefaultParameterSetName = 'Sign')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Generate')]
    [switch]$GenerateKey,

    [Parameter(ParameterSetName = 'Generate')]
    [switch]$Force,

    [Parameter(Mandatory = $true, ParameterSetName = 'Sign')]
    [Parameter(Mandatory = $true, ParameterSetName = 'Verify')]
    [string]$ManifestPath,

    [Parameter(ParameterSetName = 'Sign')]
    [Parameter(ParameterSetName = 'Verify')]
    [string]$SigPath = '',

    [Parameter(Mandatory = $true, ParameterSetName = 'Verify')]
    [switch]$VerifyOnly,

    [string]$KeyPath = (Join-Path $env:USERPROFILE '.clausewitzx-keys\release_ecdsa_p256_private.key'),
    [string]$PublicKeyPath = (Join-Path $env:USERPROFILE '.clausewitzx-keys\release_ecdsa_p256_public.key'),

    [Parameter(ParameterSetName = 'Generate')]
    [string]$HeaderOutPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Format-CxxByteArray([byte[]]$bytes, [string]$indent = '    ') {
    $lines = New-Object System.Collections.Generic.List[string]
    for ($i = 0; $i -lt $bytes.Length; $i += 12) {
        $end = [Math]::Min($i + 12, $bytes.Length)
        $chunk = for ($j = $i; $j -lt $end; $j++) { '0x{0:X2}' -f $bytes[$j] }
        $lines.Add($indent + ($chunk -join ', ') + ',')
    }
    return ($lines -join [Environment]::NewLine)
}

function Get-Sha256Hex([byte[]]$bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Protect-KeyFile([string]$path) {
    $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    $null = & icacls.exe $path /inheritance:r /grant:r "${user}:(F)" 'SYSTEM:(F)' 2>&1
    if ($LASTEXITCODE -ne 0) {
        Write-Warning "Could not tighten ACL on $path (icacls exit $LASTEXITCODE)."
    }
}

if ($PSCmdlet.ParameterSetName -eq 'Generate') {
    if ((Test-Path -LiteralPath $KeyPath) -and -not $Force) {
        throw "Private key already exists at '$KeyPath'. Refusing to overwrite without -Force."
    }

    $keyDir = Split-Path -Parent $KeyPath
    if ($keyDir -and -not (Test-Path -LiteralPath $keyDir)) {
        [void][IO.Directory]::CreateDirectory($keyDir)
    }
    $pubDir = Split-Path -Parent $PublicKeyPath
    if ($pubDir -and -not (Test-Path -LiteralPath $pubDir)) {
        [void][IO.Directory]::CreateDirectory($pubDir)
    }

    $params = New-Object System.Security.Cryptography.CngKeyCreationParameters
    $params.ExportPolicy = [System.Security.Cryptography.CngExportPolicies]::AllowPlaintextExport
    $params.KeyUsage = [System.Security.Cryptography.CngKeyUsages]::Signing

    $cngKey = [System.Security.Cryptography.CngKey]::Create(
        [System.Security.Cryptography.CngAlgorithm]::ECDsaP256, $null, $params)
    try {
        $privBlob = $cngKey.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
        $pubBlob  = $cngKey.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    } finally {
        $cngKey.Dispose()
    }

    # BCRYPT_ECCKEY_BLOB magic: 'ECS1' (0x31534345) public, 'ECS2' (0x32534345) private, cbKey = 32
    if ($pubBlob.Length -ne 72 -or [BitConverter]::ToUInt32($pubBlob, 0) -ne 0x31534345 -or [BitConverter]::ToUInt32($pubBlob, 4) -ne 32) {
        throw "Unexpected ECC public blob format (len=$($pubBlob.Length))."
    }
    if ($privBlob.Length -ne 104 -or [BitConverter]::ToUInt32($privBlob, 0) -ne 0x32534345 -or [BitConverter]::ToUInt32($privBlob, 4) -ne 32) {
        throw "Unexpected ECC private blob format (len=$($privBlob.Length))."
    }

    [IO.File]::WriteAllBytes($KeyPath, $privBlob)
    Protect-KeyFile $KeyPath
    [IO.File]::WriteAllBytes($PublicKeyPath, $pubBlob)

    $xy = New-Object byte[] 64
    [Array]::Copy($pubBlob, 8, $xy, 0, 64)
    $fp = Get-Sha256Hex $pubBlob

    if ($HeaderOutPath) {
        $header = @(
            '// SPDX-License-Identifier: MIT'
            '#pragma once'
            '#include <cstdint>'
            ''
            'namespace turbo::updater {'
            ''
            '// ECDSA P-256 public key (raw X || Y, 64 bytes) for verifying manifest.json.sig.'
            ("// Public key blob SHA-256: $fp")
            'inline constexpr bool kRequireManifestSignature = true;'
            'inline constexpr uint8_t kManifestPubKeyXY[64] = {'
            (Format-CxxByteArray $xy)
            '};'
            ''
            '} // namespace turbo::updater'
            ''
        ) -join "`r`n"
        [IO.File]::WriteAllText($HeaderOutPath, $header, (New-Object System.Text.UTF8Encoding($false)))
        Write-Host "Wrote public key header : $HeaderOutPath"
    }

    Write-Host "Generated ECDSA P-256 keypair:"
    Write-Host "  Private key : $KeyPath (KEEP SECRET! Back up securely, never commit!)"
    Write-Host "  Public key  : $PublicKeyPath"
    Write-Host "  PubKey SHA  : $fp"
    Write-Host "  Blob sizes  : priv=$($privBlob.Length) B, pub=$($pubBlob.Length) B (X||Y = 64 B)"
    exit 0
}

$resolvedManifest = [IO.Path]::GetFullPath($ManifestPath)
if (-not (Test-Path -LiteralPath $resolvedManifest -PathType Leaf)) {
    throw "Manifest file not found: $resolvedManifest"
}
if (-not $SigPath) {
    $SigPath = $resolvedManifest + '.sig'
}
$resolvedSig = [IO.Path]::GetFullPath($SigPath)
$manifestBytes = [IO.File]::ReadAllBytes($resolvedManifest)

if ($PSCmdlet.ParameterSetName -eq 'Verify') {
    if (-not (Test-Path -LiteralPath $resolvedSig -PathType Leaf)) {
        Write-Error "Signature file not found: $resolvedSig"
        exit 1
    }
    $sigBytes = [IO.File]::ReadAllBytes($resolvedSig)
    if ($sigBytes.Length -ne 64) {
        Write-Error "Invalid signature length: $($sigBytes.Length) bytes (expected 64)."
        exit 1
    }
    if (Test-Path -LiteralPath $PublicKeyPath -PathType Leaf) {
        $pubBlob = [IO.File]::ReadAllBytes($PublicKeyPath)
    } elseif (Test-Path -LiteralPath $KeyPath -PathType Leaf) {
        $pk = [System.Security.Cryptography.CngKey]::Import(
            [IO.File]::ReadAllBytes($KeyPath), [System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
        try { $pubBlob = $pk.Export([System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob) } finally { $pk.Dispose() }
    } else {
        throw "Public key not found: $PublicKeyPath"
    }

    $pubKey = [System.Security.Cryptography.CngKey]::Import(
        $pubBlob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPublicBlob)
    $ecdsa = New-Object System.Security.Cryptography.ECDsaCng($pubKey)
    try {
        $ok = $ecdsa.VerifyData($manifestBytes, $sigBytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    } finally {
        $ecdsa.Dispose()
        $pubKey.Dispose()
    }
    if (-not $ok) {
        Write-Error "SIGNATURE INVALID for $resolvedManifest"
        exit 1
    }
    Write-Host "SIGNATURE VALID: $resolvedManifest (sig=$($sigBytes.Length) B, manifest=$($manifestBytes.Length) B, sha256=$(Get-Sha256Hex $manifestBytes))"
    exit 0
}

# Sign mode
if (-not (Test-Path -LiteralPath $KeyPath -PathType Leaf)) {
    throw "Private key not found: $KeyPath. Run with -GenerateKey first."
}
$privBlob = [IO.File]::ReadAllBytes($KeyPath)
if ($privBlob.Length -ne 104 -or [BitConverter]::ToUInt32($privBlob, 0) -ne 0x32534345 -or [BitConverter]::ToUInt32($privBlob, 4) -ne 32) {
    throw "Invalid ECC private blob at $KeyPath."
}
$privKey = [System.Security.Cryptography.CngKey]::Import(
    $privBlob, [System.Security.Cryptography.CngKeyBlobFormat]::EccPrivateBlob)
$ecdsa = New-Object System.Security.Cryptography.ECDsaCng($privKey)
try {
    $sigBytes = $ecdsa.SignData($manifestBytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    if ($sigBytes.Length -ne 64) {
        throw "Unexpected ECDSA P-256 signature length: $($sigBytes.Length) (expected 64)."
    }
    if (-not $ecdsa.VerifyData($manifestBytes, $sigBytes, [System.Security.Cryptography.HashAlgorithmName]::SHA256)) {
        throw "Self-verification failed immediately after signing!"
    }
} finally {
    $ecdsa.Dispose()
    $privKey.Dispose()
}

$tmpSig = "$resolvedSig.tmp-$([guid]::NewGuid().ToString('N'))"
$bakSig = "$resolvedSig.bak-$([guid]::NewGuid().ToString('N'))"
try {
    [IO.File]::WriteAllBytes($tmpSig, $sigBytes)
    if ([IO.File]::Exists($resolvedSig)) {
        [IO.File]::Replace($tmpSig, $resolvedSig, $bakSig)
    } else {
        [IO.File]::Move($tmpSig, $resolvedSig)
    }
} finally {
    Remove-Item -LiteralPath $tmpSig, $bakSig -Force -ErrorAction SilentlyContinue
}

Write-Host "Signed manifest successfully:"
Write-Host "  Manifest  : $resolvedManifest ($($manifestBytes.Length) B, sha256=$(Get-Sha256Hex $manifestBytes))"
Write-Host "  Signature : $resolvedSig ($($sigBytes.Length) B, ECDSA P-256 / SHA-256)"
