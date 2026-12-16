# Make the Windows installer dist\waregone-<version>-x64.msi from dist\waregone.
# Run scripts\build-app.ps1 first. Needs the .NET SDK; it installs WiX 5 as a local tool.
#   powershell -ExecutionPolicy Bypass -File scripts\build-msi.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
foreach ($f in "waregone.exe", "bin\wg.exe", "bin\wg-agent.exe", "bin\wg-agentw.exe") {
    if (-not (Test-Path "dist\waregone\$f")) { throw "dist\waregone\$f is missing: run scripts\build-app.ps1 first" }
}
$version = (Select-String -Path pyproject.toml -Pattern '^version = "(\d+\.\d+\.\d+)"').Matches[0].Groups[1].Value
$wix = "build\wix\wix.exe"
if (-not (Test-Path $wix)) {
    dotnet tool install wix --version 5.0.2 --tool-path build\wix
    if ($LASTEXITCODE -ne 0) { throw "the WiX install failed" }
}
$msi = "dist\waregone-$version-x64.msi"
& $wix build packaging\windows\waregone.wxs -arch x64 -wx -d "Version=$version" -d "Repo=$PWD" -o $msi
if ($LASTEXITCODE -ne 0) { throw "wix build failed" }
if ((Get-Item $msi).Length -lt 50MB) { throw "the MSI is too small: the app files are missing" }
Write-Host "Built: $msi"
