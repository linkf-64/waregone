# Build the Waregone desktop app for Windows into dist\waregone\.
# Needs Python 3.10-3.12 (64-bit). Run from any folder:
#   powershell -ExecutionPolicy Bypass -File scripts\build-app.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
if (-not (Test-Path ".venv")) { py -3.12 -m venv .venv }
$py = ".venv\Scripts\python.exe"
& $py -m pip install --quiet -e ".[app]"
& $py packaging\make_icons.py packaging\build-icons
& $py -m PyInstaller --noconfirm --clean --distpath dist --workpath build\pyinstaller packaging\waregone.spec
Compress-Archive -Force -Path dist\waregone -DestinationPath dist\waregone-windows.zip
Write-Host "Built: dist\waregone\waregone.exe and dist\waregone-windows.zip"
