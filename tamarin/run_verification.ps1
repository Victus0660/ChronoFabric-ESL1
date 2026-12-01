<#
.SYNOPSIS
    Run Tamarin Prover formal verification on Baseline and ChronoFabric models via Docker.
#>

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ResultsDir = Join-Path $ScriptDir "results"

if (-not (Test-Path $ResultsDir)) {
    New-Item -ItemType Directory -Path $ResultsDir | Out-Null
}

Write-Host "[1/3] Checking Docker daemon status..." -ForegroundColor Cyan
$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$dockerCheck = docker info --format "{{.ServerVersion}}" 2>&1
$dockerExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($dockerExit -ne 0) {
    Write-Warning "Docker Desktop daemon is NOT running."
    Write-Host "Please start Docker Desktop first, then re-run this script:" -ForegroundColor Yellow
    Write-Host "  .\tamarin\run_verification.ps1" -ForegroundColor White
    exit 1
}
Write-Host "Docker daemon active (Engine v$dockerCheck)." -ForegroundColor Green

$models = @(
    @{ File = "01_baseline_multiadmin.spthy"; Out = "01_baseline_multiadmin.txt" },
    @{ File = "02_chronofabric_hardened.spthy"; Out = "02_chronofabric_hardened.txt" }
)

foreach ($m in $models) {
    $modelFile = $m.File
    $outPath = Join-Path $ResultsDir $m.Out
    Write-Host "`n[Running Tamarin Prover] $modelFile ..." -ForegroundColor Cyan

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $prevEap2 = $ErrorActionPreference
    $ErrorActionPreference = "Continue"
    docker run --rm -v "${ScriptDir}:/work" -w /work `
        lmandrelli/tamarin-prover:1.10.0 `
        tamarin-prover --prove $modelFile 2>&1 | Tee-Object -FilePath $outPath
    $exitCode = $LASTEXITCODE
    $ErrorActionPreference = $prevEap2
    $sw.Stop()

    Add-Content -Path $outPath -Value "`n--- Wall-clock runtime: $([math]::Round($sw.Elapsed.TotalSeconds, 3)) s ---"
    if ($exitCode -ne 0) {
        Write-Warning "Tamarin exited with non-zero status ($exitCode) on $modelFile. Inspect $outPath."
    } else {
        Write-Host "Completed $modelFile in $([math]::Round($sw.Elapsed.TotalSeconds, 3)) s -> $outPath" -ForegroundColor Green
    }
}

Write-Host "`nDone! Results saved under tamarin\results\" -ForegroundColor Green
