param(
    [string]$Message = ""
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot

Set-Location $RepoRoot

Write-Host "==========================================" -ForegroundColor Cyan
Write-Host "  PrimeProxy: Git Commit & Push Automation" -ForegroundColor Cyan
Write-Host "==========================================" -ForegroundColor Cyan

# 1. Check Git status
$status = git status --porcelain
if (-not $status) {
    Write-Host "[OK] Working tree clean - nothing to commit." -ForegroundColor Green
    exit 0
}

Write-Host "`nModified files:" -ForegroundColor Yellow
git status -s

# 2. Commit message
if (-not $Message -or $Message.Trim() -eq "") {
    $dateStr = Get-Date -Format "yyyy-MM-dd HH:mm"
    $changedCount = ($status | Measure-Object).Count
    $Message = "Update: automatic sync of $changedCount files ($dateStr)"
    Write-Host "`nDefault commit message: $Message" -ForegroundColor Gray
}

# 3. Stage and commit
Write-Host "`n[1/3] Staging files (git add .)..." -ForegroundColor Cyan
git add .

Write-Host "[2/3] Creating commit..." -ForegroundColor Cyan
git commit -m $Message
if ($LASTEXITCODE -ne 0) {
    Write-Host "[FAIL] Git commit failed." -ForegroundColor Red
    exit $LASTEXITCODE
}

# 4. Push to GitHub
Write-Host "[3/3] Pushing to origin main (git push origin main)..." -ForegroundColor Cyan
git push origin main
if ($LASTEXITCODE -ne 0) {
    Write-Host "[FAIL] Git push failed." -ForegroundColor Red
    exit $LASTEXITCODE
}

$commitHash = git rev-parse --short HEAD
Write-Host "`n[SUCCESS] Successfully committed and pushed to GitHub!" -ForegroundColor Green
Write-Host "Commit hash: $commitHash" -ForegroundColor Green
Write-Host "Branch: main" -ForegroundColor Green
Write-Host "Message: $Message" -ForegroundColor Green
