<#
.SYNOPSIS
    Cross-compile Vanilla vs ChronoFabric C++17 prototype for ARM Cortex-M33 and run x86 differential tests via Docker.
#>

$ErrorActionPreference = "Stop"
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$RepoRoot = Split-Path -Parent (Split-Path -Parent $ScriptDir)
$OutFile = Join-Path $RepoRoot "experiments\results\cpp_arm_footprint.txt"

$prevEap = $ErrorActionPreference
$ErrorActionPreference = "Continue"
$dockerVer = docker info --format "{{.ServerVersion}}" 2>&1
$dockerExit = $LASTEXITCODE
$ErrorActionPreference = $prevEap
if ($dockerExit -ne 0) {
    Write-Warning "Docker Desktop daemon is NOT running. Start Docker Desktop from Windows Start Menu first."
    exit 1
}

Write-Host "Running ARM Cortex-M33 cross-compilation & C++17 differential tests in alpine:3.20 container..." -ForegroundColor Cyan

# Ensure LF line endings on build_in_docker.sh before running in Linux container
$shPath = Join-Path $ScriptDir "build_in_docker.sh"
$content = (Get-Content -Raw $shPath) -replace "`r`n", "`n"
[System.IO.File]::WriteAllText($shPath, $content, (New-Object System.Text.UTF8Encoding($false)))

$prevEap2 = $ErrorActionPreference
$ErrorActionPreference = "Continue"
docker run --rm -v "${ScriptDir}:/work" alpine:3.20 sh /work/build_in_docker.sh
$exitCode = $LASTEXITCODE
$ErrorActionPreference = $prevEap2

if ($exitCode -ne 0) {
    Write-Warning "Container exited with code $exitCode."
    exit $exitCode
}
Copy-Item -Force (Join-Path $ScriptDir "cpp_arm_footprint_out.txt") $OutFile
Write-Host "`nSaved results to $OutFile" -ForegroundColor Green
