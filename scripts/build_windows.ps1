$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path "$PSScriptRoot\.."
$AppDir = Join-Path $RepoRoot "apps\veyl_app"

Write-Host "==> 1. Building KuroPass Rust binaries & veyl_ffi.dll (Windows x64)..."
Push-Location $RepoRoot
cargo build --release -p veyl-ffi -p veyl-cli -p veyl-daemon -p veyl-relay
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Copy-Item -Force "target\release\veyl_ffi.dll" (Join-Path $AppDir "windows\veyl_ffi.dll")
Pop-Location

Write-Host "==> 2. Building Windows Flutter Release bundle..."
Push-Location $AppDir
flutter pub get
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
flutter build windows --release
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
$OutDir = Join-Path $AppDir "build\windows\x64\runner\Release"
Copy-Item -Force (Join-Path $AppDir "windows\veyl_ffi.dll") (Join-Path $OutDir "veyl_ffi.dll")
Pop-Location

$OutZipDir = if ($env:OUT_DIR) { $env:OUT_DIR } else { Join-Path $RepoRoot "apps\kuropass_web\downloads" }
New-Item -ItemType Directory -Force -Path $OutZipDir | Out-Null
$StageParent = Join-Path ([System.IO.Path]::GetTempPath()) ("kuropass-win-" + [System.Guid]::NewGuid().ToString("N"))
$StageDir = Join-Path $StageParent "KuroPass-windows-x64"
New-Item -ItemType Directory -Force -Path $StageDir | Out-Null
try {
    Copy-Item -Recurse -Force (Join-Path $OutDir "*") $StageDir
    foreach ($bin in @("kuropass.exe", "kuropassd.exe", "kuropass-native-host.exe", "kuropass-relay.exe")) {
        $BinPath = Join-Path $RepoRoot (Join-Path "target\release" $bin)
        if (Test-Path $BinPath) {
            Copy-Item -Force $BinPath (Join-Path $StageDir $bin)
        }
    }
    $HostInstaller = Join-Path $RepoRoot "scripts\install_chrome_host_windows.ps1"
    if (Test-Path $HostInstaller) {
        Copy-Item -Force $HostInstaller (Join-Path $StageDir "install_chrome_host_windows.ps1")
    }
    $TempZip = Join-Path $StageParent "KuroPass-windows-x64.zip"
    $OutZip = Join-Path $OutZipDir "KuroPass-windows-x64.zip"
    Compress-Archive -Path $StageDir -DestinationPath $TempZip -Force
    Move-Item -Force $TempZip $OutZip
    $Hash = (Get-FileHash $OutZip -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "$Hash  $OutZip"
}
finally {
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue $StageParent
}

Write-Host "DONE -> $OutDir"
