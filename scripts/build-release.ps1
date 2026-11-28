param(
    [switch]$SkipRust = $false,
    [switch]$SkipFrontend = $false
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

# Add cargo and node to path if needed
if (-not (Get-Command cargo -ErrorAction SilentlyContinue)) {
    if (Test-Path "C:\Users\kiril\.cargo\bin\cargo.exe") {
        $env:PATH = "C:\Users\kiril\.cargo\bin;" + $env:PATH
    }
}

Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "  PrimeBypass: Release Build with Installer  " -ForegroundColor Cyan
Write-Host "=============================================" -ForegroundColor Cyan
Write-Host "Repository root: $RepoRoot`n" -ForegroundColor Gray

$sw = [System.Diagnostics.Stopwatch]::StartNew()

# 1. Build Rust backend
if (-not $SkipRust) {
    Write-Host "[1/3] Building Rust server in release mode (cargo build --release -p primecore-server)..." -ForegroundColor Cyan
    Set-Location $RepoRoot
    cargo build --release -p primecore-server
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] Failed to build Rust server!" -ForegroundColor Red
        exit $LASTEXITCODE
    }
    $serverExe = Join-Path $RepoRoot "target\release\primecore-server.exe"
    if (Test-Path $serverExe) {
        $sizeMb = [math]::Round((Get-Item $serverExe).Length / 1MB, 2)
        Write-Host "  -> primecore-server.exe built ($sizeMb MB)" -ForegroundColor Green
    } else {
        Write-Host "[FAIL] primecore-server.exe not found in target\release!" -ForegroundColor Red
        exit 1
    }
} else {
    Write-Host "[1/3] Skipping Rust server build (-SkipRust)." -ForegroundColor DarkYellow
}

# 2. Build Vite Frontend
$shellDir = Join-Path $RepoRoot "next\app-shell"
Set-Location $shellDir

if (-not $SkipFrontend) {
    Write-Host "`n[2/3] Building Vite frontend (npm run build)..." -ForegroundColor Cyan
    npm.cmd run build
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] Failed to build frontend!" -ForegroundColor Red
        exit $LASTEXITCODE
    }
    Write-Host "  -> Frontend compiled successfully into dist/" -ForegroundColor Green
} else {
    Write-Host "`n[2/3] Skipping frontend build (-SkipFrontend)." -ForegroundColor DarkYellow
}

# 3. Package installer with electron-builder
Write-Host "`n[3/3] Packaging PrimeBypass installer (electron-builder)..." -ForegroundColor Cyan
npm.cmd run dist
if ($LASTEXITCODE -ne 0) {
    Write-Host "[FAIL] electron-builder failed!" -ForegroundColor Red
    exit $LASTEXITCODE
}

$sw.Stop()
$elapsed = [math]::Round($sw.Elapsed.TotalSeconds, 1)

# 4. Locate created installer
$possibleReleaseDirs = @(
    (Join-Path $shellDir "release"),
    (Join-Path $RepoRoot "release")
)

$installers = @()
foreach ($dir in $possibleReleaseDirs) {
    if (Test-Path $dir) {
        $found = Get-ChildItem -Path $dir -Filter "PrimeBypass-Setup-*.exe" -File | Sort-Object LastWriteTime -Descending
        if ($found) {
            $installers += $found
        }
    }
}

Write-Host "`n=============================================" -ForegroundColor Green
Write-Host "  [SUCCESS] Release built successfully in $elapsed s!" -ForegroundColor Green
Write-Host "=============================================" -ForegroundColor Green

if ($installers.Count -gt 0) {
    $targetExe = $installers[0]
    
    # Копируем в корневую папку release/ для быстрого и удобного доступа
    $rootReleaseDir = Join-Path $RepoRoot "release"
    if (-not (Test-Path $rootReleaseDir)) {
        New-Item -ItemType Directory -Path $rootReleaseDir -Force | Out-Null
    }
    $rootExePath = Join-Path $rootReleaseDir $targetExe.Name
    if ($targetExe.FullName -ne $rootExePath) {
        Copy-Item -Path $targetExe.FullName -Destination $rootExePath -Force
        $targetExe = Get-Item $rootExePath
    }

    $sizeMb = [math]::Round($targetExe.Length / 1MB, 2)
    $hash = (Get-FileHash -Path $targetExe.FullName -Algorithm SHA256).Hash

    Write-Host "Installer:" -ForegroundColor Cyan
    Write-Host "  Path:   $($targetExe.FullName)" -ForegroundColor White
    Write-Host "  Size:   $sizeMb MB ($($targetExe.Length) bytes)" -ForegroundColor White
    Write-Host "  SHA256: $hash" -ForegroundColor White
} else {
    Write-Host "Warning: PrimeBypass-Setup-*.exe not found in release folders." -ForegroundColor Yellow
}
