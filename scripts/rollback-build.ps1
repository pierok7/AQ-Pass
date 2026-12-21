<#
.SYNOPSIS
    AQ-Pass offline release & vault rollback utility (ADR-001).

.DESCRIPTION
    Verifies the SHA-256 checksum of releases/<Version>/aq-pass.exe against
    releases/<Version>/SHA256SUMS.txt, safely replaces the installed executable,
    and optionally restores an immutable pre-migration-vN-*.aqp.bak vault backup.

.EXAMPLE
    .\scripts\rollback-build.ps1 -Version v1.0.0 -ReleasesRoot .\releases -InstallPath .\aq-pass.exe

.EXAMPLE
    .\scripts\rollback-build.ps1 -Version v1.0.0 -ReleasesRoot .\releases -InstallPath .\aq-pass.exe `
        -PreMigrationBackupPath .\backups\pre-migration-v1-20261220T153233Z.aqp.bak `
        -TargetVaultPath .\vault.aqp
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^v?\d+\.\d+\.\d+([\-+][A-Za-z0-9\.\-]+)?$')]
    [string]$Version,

    [string]$ReleasesRoot = "releases",

    [string]$InstallPath = "aq-pass.exe",

    [string]$PreMigrationBackupPath,

    [string]$TargetVaultPath,

    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Get-ExpectedSha256 {
    param(
        [Parameter(Mandatory = $true)][string]$SumsPath,
        [Parameter(Mandatory = $true)][string]$TargetFileName
    )

    if (-not (Test-Path -LiteralPath $SumsPath)) {
        throw "Checksum file not found: $SumsPath"
    }

    $lines = Get-Content -LiteralPath $SumsPath
    foreach ($rawLine in $lines) {
        $line = $rawLine.Trim()
        if ([string]::IsNullOrWhiteSpace($line) -or $line.StartsWith("#")) {
            continue
        }
        $parts = $line -split '\s+', 2
        if ($parts.Count -lt 2) {
            continue
        }
        $hash = $parts[0].Trim().ToLowerInvariant()
        $file = $parts[1].Trim().TrimStart('*')
        if ($file.Equals($TargetFileName, [System.StringComparison]::OrdinalIgnoreCase)) {
            return $hash
        }
    }

    throw "Entry for '$TargetFileName' not found in $SumsPath"
}

function Copy-FileAtomicSafe {
    param(
        [Parameter(Mandatory = $true)][string]$SourcePath,
        [Parameter(Mandatory = $true)][string]$DestinationPath
    )

    $destFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($DestinationPath)
    $destDir = [System.IO.Path]::GetDirectoryName($destFull)
    if (-not (Test-Path -LiteralPath $destDir)) {
        New-Item -ItemType Directory -Path $destDir -Force | Out-Null
    }

    $tmpPath = Join-Path $destDir (".{0}.{1}.rollback.tmp" -f [System.IO.Path]::GetFileName($destFull), [Guid]::NewGuid().ToString("N"))
    try {
        Copy-Item -LiteralPath $SourcePath -Destination $tmpPath -Force
        if (Test-Path -LiteralPath $destFull) {
            $prevBackup = "$destFull.prev.bak"
            [System.IO.File]::Replace($tmpPath, $destFull, $prevBackup, $true)
        } else {
            Move-Item -LiteralPath $tmpPath -Destination $destFull -Force
        }
    } finally {
        if (Test-Path -LiteralPath $tmpPath) {
            Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue
        }
    }
}

# Resolve all paths relative to PowerShell's $PWD (never .NET's process working dir)
$releasesRootFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($ReleasesRoot)
$installPathFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($InstallPath)

# Normalize version directory (accepts "1.0.0" or "v1.0.0")
$normalizedVersion = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
$releaseDir = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath((Join-Path $releasesRootFull $normalizedVersion))

# Canonical containment check: $releaseDir MUST remain strictly under $releasesRootFull (MED-04)
$releasesRootPrefix = $releasesRootFull.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
if (-not $releaseDir.StartsWith($releasesRootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    throw "Release directory '$releaseDir' escapes ReleasesRoot '$releasesRootFull'."
}

$releaseBinary = Join-Path $releaseDir "aq-pass.exe"
$sumsFile = Join-Path $releaseDir "SHA256SUMS.txt"

if (-not (Test-Path -LiteralPath $releaseBinary)) {
    throw "Release binary not found: $releaseBinary"
}

# 1. Verify release binary SHA-256 against SHA256SUMS.txt
$expectedExeHash = Get-ExpectedSha256 -SumsPath $sumsFile -TargetFileName "aq-pass.exe"
$actualExeHash = (Get-FileHash -LiteralPath $releaseBinary -Algorithm SHA256).Hash.ToLowerInvariant()

if ($actualExeHash -ne $expectedExeHash) {
    throw "SHA-256 mismatch for $releaseBinary! Expected: $expectedExeHash, Actual: $actualExeHash"
}

Write-Host "[OK] Verified $releaseBinary SHA-256: $actualExeHash"

# 2. Optional pre-migration vault backup validation (fail-closed .sha256 mandatory, ALT-09)
$preMigrationBackupFull = $null
$targetVaultFull = $null
if (-not [string]::IsNullOrWhiteSpace($PreMigrationBackupPath)) {
    if ([string]::IsNullOrWhiteSpace($TargetVaultPath)) {
        throw "When -PreMigrationBackupPath is provided, -TargetVaultPath is mandatory."
    }
    $preMigrationBackupFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($PreMigrationBackupPath)
    $targetVaultFull = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($TargetVaultPath)

    if (-not (Test-Path -LiteralPath $preMigrationBackupFull)) {
        throw "Pre-migration backup not found: $preMigrationBackupFull"
    }

    $sidecarPath = "$preMigrationBackupFull.sha256"
    if (-not (Test-Path -LiteralPath $sidecarPath)) {
        throw "Mandatory SHA-256 sidecar not found for pre-migration backup: $sidecarPath"
    }

    $actualVaultHash = (Get-FileHash -LiteralPath $preMigrationBackupFull -Algorithm SHA256).Hash.ToLowerInvariant()
    $backupFileName = [System.IO.Path]::GetFileName($preMigrationBackupFull)
    $expectedVaultHash = Get-ExpectedSha256 -SumsPath $sidecarPath -TargetFileName $backupFileName
    if ($actualVaultHash -ne $expectedVaultHash) {
        throw "SHA-256 mismatch for pre-migration backup $preMigrationBackupFull! Expected: $expectedVaultHash, Actual: $actualVaultHash"
    }
    Write-Host "[OK] Verified pre-migration vault backup SHA-256: $actualVaultHash"
}

if ($DryRun) {
    Write-Host "[DRY-RUN] Validation succeeded. No files were modified."
    exit 0
}

# 3. Safe replacement of aq-pass.exe
Copy-FileAtomicSafe -SourcePath $releaseBinary -DestinationPath $installPathFull
Write-Host "[OK] Rolled back binary to $installPathFull (previous binary saved as $installPathFull.prev.bak if present)."

# 4. Optional atomic restore of pre-migration vault backup
if (-not [string]::IsNullOrWhiteSpace($preMigrationBackupFull)) {
    Copy-FileAtomicSafe -SourcePath $preMigrationBackupFull -DestinationPath $targetVaultFull
    Write-Host "[OK] Restored pre-migration vault backup to $targetVaultFull."
}

Write-Host "[DONE] Rollback to $normalizedVersion completed successfully."
exit 0
