#!/usr/bin/env pwsh
# =============================================================================
# wp-audit-harness Test Round Runner
#
# Runs every scan mode on every plugin in a test plugins directory and
# preserves full logs + findings for each mode, so results can be used to
# refine, optimize, and finetune the harness.
#
# Output layout:
#   <out-root>/<plugin-slug>/<mode>/
#     pipeline_summary.json      -- full pipeline summary (all stages, counts, receipt chain)
#     run_manifest.json          -- versioned run state manifest with artifact hashes
#     cog1/                      -- Cog 1 intake artifacts
#     cog2/                      -- Cog 2 eligibility_decision.json
#     cog3/                      -- Cog 3 code_graph.db, stubs
#     cog4/                      -- Cog 4 gates.db, cog4_summary.json, SARIF reports
#     cog5/                      -- Cog 5 agent.db, survivors_raw.jsonl, review_queue.jsonl
#     cog6/                      -- Cog 6 dedupe_summary.json, remediation.jsonl, findings.sarif, packets/
#     run.log                    -- stdout/stderr from the harness run
#     run.meta.json              -- timing, exit code, mode, plugin path
#
# =============================================================================
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)]
    [string]$PluginDir,           # Directory containing plugin .zip files

    [Parameter(Mandatory=$true)]
    [string]$OutRoot,             # Root output directory for all test runs

    [string[]]$ScanModes = @("full","quick","decjan","rest-api","ajax","shortcode","file-ops","database","auth","xss","deserialization"),

    [int]$MaxConcurrent = 1,      # Plugins run sequentially by default (safe for SQLite)

    [switch]$DryRun,              # List what would run, don't execute
    [switch]$Resume               # Skip plugin+mode combos that already completed
)

$ErrorActionPreference = "Stop"
$harnessRoot = Resolve-Path "C:\Users\ACER\Downloads\wp-audit-harness-complete-2026-12-20\wp-audit-harness-v2\wp-audit-harness"
$python = "python"
$timestamp = Get-Date -Format "yyyyMMdd-HHmmss"
$masterLog = Join-Path $OutRoot "master_run_$timestamp.log"
$masterMeta = Join-Path $OutRoot "master_meta_$timestamp.json"

# Create output root BEFORE any logging
if (-not (Test-Path $OutRoot)) { New-Item -ItemType Directory -Path $OutRoot -Force | Out-Null }

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------
function Write-MasterLog {
    param([string]$Message, [string]$Level = "INFO")
    $ts = Get-Date -Format "yyyy-MM-dd HH:mm:ss.fff"
    $line = "[$ts] [$Level] $Message"
    Add-Content -Path $masterLog -Value $line -ErrorAction SilentlyContinue
    Write-Host $line
}

function Extract-SlugFromZip {
    param([string]$ZipPath)
    $name = [System.IO.Path]::GetFileNameWithoutExtension($ZipPath)
    # Remove version suffix like .1.5.0 -> accordion-blocks
    if ($name -match '^(.+?)\.\d+\.\d+(?:\.\d+)?$') {
        return $matches[1]
    }
    return $name
}

function Is-RunComplete {
    param([string]$ModeDir)
    $summary = Join-Path $ModeDir "pipeline_summary.json"
    $meta = Join-Path $ModeDir "run.meta.json"
    if (-not (Test-Path $summary)) { return $false }
    if (-not (Test-Path $meta)) { return $false }
    try {
        $metaObj = Get-Content $meta -Raw | ConvertFrom-Json
        if ($metaObj.exit_code -ne 0) { return $false }
    } catch {
        return $false
    }
    return $true
}

function Save-Artifacts {
    param([string]$SrcOutDir, [string]$DstModeDir, [string]$PluginSlug, [string]$Mode)
    # Copy the entire harness output directory into the mode dir
    if (Test-Path $SrcOutDir) {
        Copy-Item -Path $SrcOutDir -Destination $DstModeDir -Recurse -Force -ErrorAction SilentlyContinue
    }
    # Also write a consolidated run.meta.json
    $meta = @{
        plugin_slug = $PluginSlug
        scan_mode = $Mode
        harness_out_dir = $SrcOutDir
        completed_at = (Get-Date -Format "o")
        artifacts = @{}
    }
    # List key artifacts if present
    $keyFiles = @("pipeline_summary.json","run_manifest.json","cog4_summary.json","cog5_summary.json",
                  "dedupe_summary.json","survivors_raw.jsonl","review_queue.jsonl","remediation.jsonl",
                  "findings.sarif","eligibility_decision.json")
    foreach ($kf in $keyFiles) {
        $p = Join-Path $SrcOutDir $kf
        if (Test-Path $p) { $meta.artifacts[$kf] = $true }
        # Also check in cog subdirs
        $p2 = Join-Path (Join-Path $SrcOutDir "cog4") $kf
        if (Test-Path $p2) { $meta.artifacts["cog4/$kf"] = $true }
        $p3 = Join-Path (Join-Path $SrcOutDir "cog5") $kf
        if (Test-Path $p3) { $meta.artifacts["cog5/$kf"] = $true }
        $p4 = Join-Path (Join-Path $SrcOutDir "cog6") $kf
        if (Test-Path $p4) { $meta.artifacts["cog6/$kf"] = $true }
    }
    $meta | ConvertTo-Json -Depth 10 | Out-File -FilePath (Join-Path $DstModeDir "run.meta.json") -Encoding UTF8
}

# ---------------------------------------------------------------------------
# Discover plugins
# ---------------------------------------------------------------------------
$pluginZips = Get-ChildItem -Path $PluginDir -Filter "*.zip" -File | Sort-Object Name
if ($pluginZips.Count -eq 0) {
    Write-MasterLog "No .zip files found in $PluginDir" "ERROR"
    exit 1
}

Write-MasterLog "Discovered $($pluginZips.Count) plugin zips in $PluginDir"
Write-MasterLog "Scan modes: $($ScanModes -join ', ')"
Write-MasterLog "Total combinations: $($pluginZips.Count * $ScanModes.Count)"
Write-MasterLog "Output root: $OutRoot"
Write-MasterLog "DryRun: $DryRun | Resume: $Resume"

# ---------------------------------------------------------------------------
# Dry run
# ---------------------------------------------------------------------------
if ($DryRun) {
    Write-MasterLog "=== DRY RUN - no execution ==="
    foreach ($zip in $pluginZips) {
        $slug = Extract-SlugFromZip $zip.FullName
        foreach ($mode in $ScanModes) {
            Write-Host "  $slug | $mode"
        }
    }
    exit 0
}

# ---------------------------------------------------------------------------
# Create output root
# ---------------------------------------------------------------------------
if (-not (Test-Path $OutRoot)) { New-Item -ItemType Directory -Path $OutRoot -Force | Out-Null }

# Initialize master meta
$runs = @()

# ---------------------------------------------------------------------------
# Main loop: plugin × mode
# ---------------------------------------------------------------------------
$total = $pluginZips.Count * $ScanModes.Count
$completed = 0
$skipped = 0
$failed = 0

foreach ($zip in $pluginZips) {
    $slug = Extract-SlugFromZip $zip.FullName
    $pluginOutRoot = Join-Path $OutRoot $slug
    if (-not (Test-Path $pluginOutRoot)) { New-Item -ItemType Directory -Path $pluginOutRoot -Force | Out-Null }

    foreach ($mode in $ScanModes) {
        $completed++
        $modeDir = Join-Path $pluginOutRoot $mode
        $runOutDir = Join-Path $pluginOutRoot "${mode}_run"

        # Resume check
        if ($Resume -and (Is-RunComplete $modeDir)) {
            Write-MasterLog "[$completed/$total] SKIP (already complete): $slug | $mode"
            $skipped++
            continue
        }

        Write-MasterLog "[$completed/$total] RUN: $slug | $mode"

        # Build harness command (quote args containing spaces)
        $zipArg = if ($zip.FullName -match ' ') { "`"$($zip.FullName)`"" } else { $zip.FullName }
        $outArg = if ($runOutDir -match ' ') { "`"$($runOutDir)`"" } else { $runOutDir }
        $cmdArgs = @(
            "-m", "wp_audit_harness",
            "--plugin-zip", $zipArg,
            "--out-dir", $outArg,
            "--offline",
            "--scan-mode", $mode,
            "--stop-after", "cog6"
        )

        $startTime = Get-Date
        $exitCode = 0
        $stdoutFile = Join-Path $modeDir "run.log"
        $stderrFile = Join-Path $modeDir "run.err.log"

        try {
            if (-not (Test-Path $modeDir)) { New-Item -ItemType Directory -Path $modeDir -Force | Out-Null }

            # Redirect stdout and stderr to separate log files
            $psi = New-Object System.Diagnostics.ProcessStartInfo
            $psi.FileName = $python
            $psi.Arguments = ($cmdArgs -join " ")
            $psi.WorkingDirectory = $harnessRoot
            $psi.RedirectStandardOutput = $true
            $psi.RedirectStandardError = $true
            $psi.UseShellExecute = $false
            $psi.CreateNoWindow = $true

            $proc = [System.Diagnostics.Process]::Start($psi)
            $stdout = $proc.StandardOutput.ReadToEnd()
            $stderr = $proc.StandardError.ReadToEnd()
            $proc.WaitForExit()
            $exitCode = $proc.ExitCode

            Add-Content -Path $stdoutFile -Value $stdout -Encoding UTF8
            Add-Content -Path $stderrFile -Value $stderr -Encoding UTF8

            if ($exitCode -ne 0) {
                Write-MasterLog "  EXIT $exitCode (non-zero): $slug | $mode" "WARN"
                $failed++
            } else {
                Write-MasterLog "  OK: $slug | $mode"
            }
        } catch {
            $exitCode = -1
            $errMsg = $_.Exception.Message
            if (-not (Test-Path $modeDir)) { New-Item -ItemType Directory -Path $modeDir -Force | Out-Null }
            Add-Content -Path $stderrFile -Value "EXCEPTION: $errMsg`n" -Encoding UTF8
            Write-MasterLog "  EXCEPTION: $errMsg : $slug | $mode" "ERROR"
            $failed++
        }

        $endTime = Get-Date
        $durationSec = ($endTime - $startTime).TotalSeconds

        # Save artifacts + meta
        $meta = @{
            plugin_slug = $slug
            plugin_zip = $zip.FullName
            scan_mode = $mode
            harness_out_dir = $runOutDir
            mode_out_dir = $modeDir
            start_time = $startTime.ToString("o")
            end_time = $endTime.ToString("o")
            duration_seconds = [math]::Round($durationSec, 2)
            exit_code = $exitCode
            stdout_log = "run.log"
            stderr_log = "run.err.log"
            completed = ($exitCode -eq 0)
        }
        $meta | ConvertTo-Json -Depth 10 | Out-File -FilePath (Join-Path $modeDir "run.meta.json") -Encoding UTF8

        # Copy artifacts (best-effort; never fail the batch on artifact copy issues)
        try {
            Save-Artifacts -SrcOutDir $runOutDir -DstModeDir $modeDir -PluginSlug $slug -Mode $mode
        } catch {
            $errMsg = $_.Exception.Message
            Write-MasterLog ("  WARN: artifact copy failed for $slug | ${mode}: $errMsg") "WARN"
        }

        # Record in master meta
        $runEntry = @{
            plugin_slug = $slug
            scan_mode = $mode
            exit_code = $exitCode
            duration_seconds = $meta.duration_seconds
            mode_dir = $modeDir
            completed = ($exitCode -eq 0 -or $exitCode -eq 2)
        }
        $runs += $runEntry

        # Periodically write master meta
        if ($completed % 10 -eq 0) {
            $masterMetaObj = @{
                timestamp = $timestamp
                total_combinations = $total
                completed_count = $completed
                skipped_count = $skipped
                failed_count = $failed
                runs = $runs
            }
            $masterMetaObj | ConvertTo-Json -Depth 10 | Out-File -FilePath $masterMeta -Encoding UTF8
        }
    }
}

# ---------------------------------------------------------------------------
# Final master meta
# ---------------------------------------------------------------------------
$masterMetaObj = @{
    timestamp = $timestamp
    plugin_dir = $PluginDir
    out_root = $OutRoot
    scan_modes = $ScanModes
    total_combinations = $total
    completed_count = $completed
    skipped_count = $skipped
    failed_count = $failed
    runs = $runs
}
$masterMetaObj | ConvertTo-Json -Depth 10 | Out-File -FilePath $masterMeta -Encoding UTF8

Write-MasterLog "=========================================="
Write-MasterLog "TEST ROUNDS COMPLETE"
Write-MasterLog "Total: $total | Completed: $completed | Skipped: $skipped | Failed: $failed"
Write-MasterLog "Master meta: $masterMeta"
Write-MasterLog "Master log: $masterLog"
Write-MasterLog "Output root: $OutRoot"
