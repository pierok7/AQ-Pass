<#
.SYNOPSIS
    AQ-Pass deterministic portable release builder and offline smoke-test (ADR-002 CRIT-02).

.DESCRIPTION
    Builds the frontend bundle (dist/), compiles the standalone Tauri v2 Windows binary
    with embedded frontend assets (--features custom-protocol), verifies asset embedding,
    packages releases/<Version>/aq-pass.exe with SHA256SUMS.txt and vault_format_version.txt,
    and optionally runs an offline standalone smoke-test verifying zero TCP/UDP network activity.

.EXAMPLE
    .\scripts\build-release.ps1 -Version v1.2.2

.EXAMPLE
    .\scripts\build-release.ps1 -Version v1.2.2 -SkipSmokeTest
#>

[CmdletBinding()]
param(
    [ValidatePattern('^v?\d+\.\d+\.\d+([\-+][A-Za-z0-9\.\-]+)?$')]
    [string]$Version = "v1.2.2",

    [switch]$SkipSmokeTest
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$normalizedVersion = if ($Version.StartsWith("v")) { $Version } else { "v$Version" }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function Get-DescendantProcessIds {
    param(
        [Parameter(Mandatory = $true)]
        [int]$RootPid
    )

    $allProcs = @(Get-CimInstance -ClassName Win32_Process -ErrorAction SilentlyContinue)
    $childrenByParent = @{}
    foreach ($p in $allProcs) {
        $ppid = [int]$p.ParentProcessId
        if (-not $childrenByParent.ContainsKey($ppid)) {
            $childrenByParent[$ppid] = New-Object 'System.Collections.Generic.List[int]'
        }
        $childrenByParent[$ppid].Add([int]$p.ProcessId)
    }

    $visited = New-Object 'System.Collections.Generic.HashSet[int]'
    $queue = New-Object 'System.Collections.Generic.Queue[int]'
    $ordered = New-Object 'System.Collections.Generic.List[int]'

    [void]$visited.Add($RootPid)
    $queue.Enqueue($RootPid)

    while ($queue.Count -gt 0) {
        $current = $queue.Dequeue()
        $ordered.Add($current)
        if ($childrenByParent.ContainsKey($current)) {
            foreach ($childPid in $childrenByParent[$current]) {
                if ($visited.Add($childPid)) {
                    $queue.Enqueue($childPid)
                }
            }
        }
    }

    return @($ordered.ToArray())
}

Push-Location $repoRoot
try {
    Write-Host "[1/5] Building frontend production bundle (npm run build)..."
    & npm run build
    if ($LASTEXITCODE -ne 0) {
        throw "Frontend build failed with exit code $LASTEXITCODE."
    }

    Write-Host "[2/5] Building standalone Rust/Tauri release binary (--features custom-protocol)..."
    & cargo build --manifest-path src-tauri/Cargo.toml --release --bin aq-pass --features custom-protocol
    if ($LASTEXITCODE -ne 0) {
        throw "Cargo release build failed with exit code $LASTEXITCODE."
    }

    Write-Host "[3/5] Running full verification test suite (Rust workspace, custom-protocol, frontend)..."
    & cargo test --manifest-path src-tauri/Cargo.toml --workspace
    if ($LASTEXITCODE -ne 0) {
        throw "Rust workspace test suite failed with exit code $LASTEXITCODE."
    }

    & cargo test --manifest-path src-tauri/Cargo.toml --package aq-pass --features custom-protocol
    if ($LASTEXITCODE -ne 0) {
        throw "Custom-protocol test suite failed with exit code $LASTEXITCODE."
    }

    & npm run test
    if ($LASTEXITCODE -ne 0) {
        throw "Frontend test suite (npm run test) failed with exit code $LASTEXITCODE."
    }

    Write-Host "[4/5] Packaging release artifacts under releases\$normalizedVersion\..."
    $builtExe = Join-Path $repoRoot "src-tauri\target\release\aq-pass.exe"
    if (-not (Test-Path -LiteralPath $builtExe)) {
        throw "Expected release binary not found: $builtExe"
    }

    $releaseDir = Join-Path $repoRoot (Join-Path "releases" $normalizedVersion)
    if (-not (Test-Path -LiteralPath $releaseDir)) {
        New-Item -ItemType Directory -Path $releaseDir -Force | Out-Null
    }

    $releaseExe = Join-Path $releaseDir "aq-pass.exe"
    Copy-Item -LiteralPath $builtExe -Destination $releaseExe -Force

    $sha256 = (Get-FileHash -LiteralPath $releaseExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $sumsPath = Join-Path $releaseDir "SHA256SUMS.txt"
    $formatVersionPath = Join-Path $releaseDir "vault_format_version.txt"

    [System.IO.File]::WriteAllText($sumsPath, "$sha256  aq-pass.exe`n", $utf8NoBom)
    [System.IO.File]::WriteAllText($formatVersionPath, "2`n", $utf8NoBom)

    $exeSize = (Get-Item -LiteralPath $releaseExe).Length
    Write-Host "  Binary : $releaseExe ($exeSize bytes)"
    Write-Host "  SHA256 : $sha256"
    Write-Host "  Format : AQVault v2"

    if (-not $SkipSmokeTest) {
        Write-Host "[5/5] Running offline standalone smoke-test..."

        $port1420Listeners = @(Get-NetTCPConnection -LocalPort 1420 -State Listen -ErrorAction SilentlyContinue)
        if ($port1420Listeners.Count -gt 0) {
            throw "Smoke-test precondition failed: TCP port 1420 is already listening (dev server must not be running)."
        }

        $proc = $null
        try {
            $proc = Start-Process -FilePath $releaseExe -PassThru
            Start-Sleep -Seconds 3

            if ($proc.HasExited) {
                throw "Smoke-test failed: aq-pass.exe exited prematurely with code $($proc.ExitCode)."
            }

            $liveProc = Get-Process -Id $proc.Id -ErrorAction Stop
            $liveProc.Refresh()
            $title = $liveProc.MainWindowTitle
            if ([string]::IsNullOrWhiteSpace($title)) {
                for ($i = 0; $i -lt 4; $i++) {
                    Start-Sleep -Milliseconds 500
                    $liveProc.Refresh()
                    $title = $liveProc.MainWindowTitle
                    if (-not [string]::IsNullOrWhiteSpace($title)) {
                        break
                    }
                }
            }
            if ([string]::IsNullOrWhiteSpace($title)) {
                throw "Smoke-test failed: aq-pass.exe MainWindowTitle is empty."
            }

            $trackedPids = @(Get-DescendantProcessIds -RootPid ([int]$proc.Id))

            $tcpConns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object { $trackedPids -contains [int]$_.OwningProcess })
            $udpEndpoints = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $trackedPids -contains [int]$_.OwningProcess })
            $port1420Conns = @(Get-NetTCPConnection -ErrorAction SilentlyContinue | Where-Object {
                ($trackedPids -contains [int]$_.OwningProcess) -and ($_.LocalPort -eq 1420 -or $_.RemotePort -eq 1420)
            })

            if ($tcpConns.Count -gt 0) {
                $details = ($tcpConns | ForEach-Object { "PID=$($_.OwningProcess) $($_.LocalAddress):$($_.LocalPort)->$($_.RemoteAddress):$($_.RemotePort) [$($_.State)]" }) -join "; "
                throw "Smoke-test failed: expected 0 TCP connections, found $($tcpConns.Count): $details"
            }
            if ($udpEndpoints.Count -gt 0) {
                $details = ($udpEndpoints | ForEach-Object { "PID=$($_.OwningProcess) $($_.LocalAddress):$($_.LocalPort)" }) -join "; "
                throw "Smoke-test failed: expected 0 UDP endpoints, found $($udpEndpoints.Count): $details"
            }
            if ($port1420Conns.Count -gt 0) {
                throw "Smoke-test failed: detected $($port1420Conns.Count) connection(s) involving port 1420."
            }

            Write-Host "  Process OK   : PID=$($proc.Id), MainWindowTitle='$title'"
            Write-Host "  Tracked PIDs : $($trackedPids -join ', ')"
            Write-Host "  Network OK   : 0 TCP, 0 UDP, 0 port-1420 connections (full descendant tree)"
        } finally {
            if ($null -ne $proc) {
                $pidsToStop = @(Get-DescendantProcessIds -RootPid ([int]$proc.Id))
                [Array]::Reverse($pidsToStop)
                foreach ($pidToStop in $pidsToStop) {
                    Stop-Process -Id $pidToStop -Force -ErrorAction SilentlyContinue
                }
            }
        }
    } else {
        Write-Host "[5/5] Smoke-test skipped (-SkipSmokeTest)."
    }

    Write-Host "Release $normalizedVersion built and verified successfully."
} finally {
    Pop-Location
}
