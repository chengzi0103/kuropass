$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path "$PSScriptRoot\.."
$ExtId = "hieaflimiejemeenlmlnmoaffinlfmnf"
$StoreExtId = "mgnijabmmeifggloicngnhidmifokfpm"
$HostName = "com.kuropass.native"

Push-Location $RepoRoot
cargo build --release -p veyl-cli --bin kuropass --bin kuropass-native-host
$BinDir = Join-Path $env:LOCALAPPDATA "KuroPass"
New-Item -ItemType Directory -Force -Path $BinDir | Out-Null
Copy-Item -Force "target\release\kuropass.exe" (Join-Path $BinDir "kuropass.exe")
Copy-Item -Force "target\release\kuropass-native-host.exe" (Join-Path $BinDir "kuropass-native-host.exe")

$ManifestPath = Join-Path $BinDir "$HostName.json"
@{
    name = $HostName
    description = "KuroPass zero-plaintext vault & 2FA native messaging bridge"
    path = (Join-Path $BinDir "kuropass-native-host.exe")
    type = "stdio"
    allowed_origins = @(
        "chrome-extension://$ExtId/",
        "chrome-extension://$StoreExtId/"
    )
} | ConvertTo-Json -Depth 4 | Set-Content -Encoding UTF8 $ManifestPath

foreach ($RegBase in @(
    "HKCU:\Software\Google\Chrome\NativeMessagingHosts\$HostName",
    "HKCU:\Software\Microsoft\Edge\NativeMessagingHosts\$HostName",
    "HKCU:\Software\BraveSoftware\Brave-Browser\NativeMessagingHosts\$HostName"
)) {
    New-Item -Path $RegBase -Force | Out-Null
    Set-ItemProperty -Path $RegBase -Name "(default)" -Value $ManifestPath
}
Pop-Location

Write-Host "Registered Windows Native Messaging Host -> $ManifestPath"
Write-Host "Now load unpacked Chrome extension from: $(Join-Path $RepoRoot 'apps\veyl_chrome')"
