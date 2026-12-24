# Packages Jam Kyber into a portable Windows x64 zip bundle (`dist/Jam-Kyber-Windows-x64.zip`)
# with native low-latency ASIO support compiled in (falls back cleanly to WASAPI if no ASIO driver).
# Usage (PowerShell on Windows):
#   .\scripts\bundle-windows.ps1

$ErrorActionPreference = "Stop"

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$ProjectDir = Resolve-Path (Join-Path $ScriptDir "..")
$DistDir = Join-Path $ProjectDir "dist"
$StagingDir = Join-Path $DistDir "Jam-Kyber-Windows"
$ZipPath = Join-Path $DistDir "Jam-Kyber-Windows-x64.zip"

Set-Location $ProjectDir

# Ensure bindgen (used by asio-sys) finds libclang when LLVM is installed in its standard location.
if (-not $env:LIBCLANG_PATH -and (Test-Path "C:\Program Files\LLVM\bin\libclang.dll")) {
    $env:LIBCLANG_PATH = "C:\Program Files\LLVM\bin"
}

Write-Host "==> Building Windows release binary (with ASIO + WASAPI support)..."
cargo build --release --features asio --bin jam-kyber

Write-Host "==> Staging portable Windows bundle..."
if (Test-Path $StagingDir) { Remove-Item -Recurse -Force $StagingDir }
if (Test-Path $ZipPath) { Remove-Item -Force $ZipPath }
New-Item -ItemType Directory -Force -Path $StagingDir | Out-Null

Copy-Item (Join-Path $ProjectDir "target\release\jam-kyber.exe") (Join-Path $StagingDir "Jam Kyber.exe")
Copy-Item (Join-Path $ProjectDir "README.md") (Join-Path $StagingDir "README.md")

Write-Host "==> Creating $ZipPath..."
Compress-Archive -Path (Join-Path $StagingDir "*") -DestinationPath $ZipPath -Force

Write-Host "==> Done! Bundle ready at: $ZipPath"
