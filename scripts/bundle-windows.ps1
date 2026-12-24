# Packages Jam Kyber into a portable Windows x64 zip bundle (`dist/Jam-Kyber-Windows-x64.zip`).
# Usage (PowerShell on Windows):
#   .\scripts\bundle-windows.ps1

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Resolve-Path (Join-Path $ScriptDir "..")
$DistDir = Join-Path $ProjectDir "dist"
$StagingDir = Join-Path $DistDir "Jam-Kyber-Windows"
$ZipPath = Join-Path $DistDir "Jam-Kyber-Windows-x64.zip"

Set-Location $ProjectDir

Write-Host "==> Building Windows release binary..."
cargo build --release --bin jam-kyber

Write-Host "==> Staging portable Windows bundle..."
if (Test-Path $StagingDir) { Remove-Item -Recurse -Force $StagingDir }
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
New-Item -ItemType Directory -Force -Path $StagingDir | Out-Null

Copy-Item (Join-Path $ProjectDir "target\release\jam-kyber.exe") (Join-Path $StagingDir "Jam Kyber.exe")
Copy-Item (Join-Path $ProjectDir "README.md") (Join-Path $StagingDir "README.md")

Write-Host "==> Creating $ZipPath..."
Compress-Archive -Path (Join-Path $StagingDir "*") -DestinationPath $ZipPath -Force

Write-Host "==> Done! Bundle ready at: $ZipPath"
