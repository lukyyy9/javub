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

# Pre-extract Steinberg ASIO SDK with tar.exe (avoids PowerShell 7 Expand-Archive bug in asio-sys).
if (-not $env:CPAL_ASIO_DIR) {
    $SdkExtract = Join-Path $env:TEMP "jam_kyber_asio_sdk"
    $ExistingHeader = if (Test-Path $SdkExtract) {
        Get-ChildItem -Path $SdkExtract -Recurse -Filter "asiodrivers.h" | Select-Object -First 1
    }
    if (-not $ExistingHeader) {
        Write-Host "==> Downloading Steinberg ASIO SDK..."
        $ZipPath = Join-Path $env:TEMP "asiosdk.zip"
        New-Item -ItemType Directory -Force -Path $SdkExtract | Out-Null
        curl.exe -fsSL -o $ZipPath "https://www.steinberg.net/asiosdk"
        tar.exe -xf $ZipPath -C $SdkExtract
        $ExistingHeader = Get-ChildItem -Path $SdkExtract -Recurse -Filter "asiodrivers.h" | Select-Object -First 1
    }
    if ($ExistingHeader) {
        $env:CPAL_ASIO_DIR = Split-Path -Parent $ExistingHeader.Directory.FullName
        Write-Host "==> Using CPAL_ASIO_DIR=$env:CPAL_ASIO_DIR"
    }
}

# Steinberg ASIO SDK 2.3.4+ includes headers relative to the SDK root (e.g. "host/pc/asiolist.h").
if ($env:CPAL_ASIO_DIR) {
    $SdkRootPosix = $env:CPAL_ASIO_DIR -replace '\\', '/'
    if (-not $env:CXXFLAGS) { $env:CXXFLAGS = "-I$SdkRootPosix" }
    if (-not $env:BINDGEN_EXTRA_CLANG_ARGS) { $env:BINDGEN_EXTRA_CLANG_ARGS = "-I$SdkRootPosix -D_ALLOW_COMPILER_AND_STL_VERSION_MISMATCH" }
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
