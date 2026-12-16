# Build the Waregone desktop app for Windows into dist\waregone\.
# The app contains the Rust programs (dist\waregone\bin\).
# Needs Python 3.10-3.12 (64-bit) and Rust (rustup.rs). Run from any folder:
#   powershell -ExecutionPolicy Bypass -File scripts\build-app.ps1
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..")
function Check($what) { if ($LASTEXITCODE -ne 0) { throw "$what failed ($LASTEXITCODE)" } }
Push-Location rust
cargo build --release --locked -p wg -p wg-agent
Pop-Location
Check "cargo build"
if (-not (Test-Path ".venv")) { py -3.12 -m venv .venv }
$py = ".venv\Scripts\python.exe"
& $py -m pip install --quiet -e ".[app]"
Check "pip install"
& $py packaging\make_icons.py packaging\build-icons
Check "make_icons"
& $py -m PyInstaller --noconfirm --clean --distpath dist --workpath build\pyinstaller packaging\waregone.spec
Check "PyInstaller"
New-Item -ItemType Directory -Force dist\waregone\bin | Out-Null
foreach ($p in "wg", "wg-agent", "wg-agentw") { Copy-Item "rust\target\release\$p.exe" dist\waregone\bin\ }
& $py packaging\make_licenses.py dist\waregone\licenses
Check "make_licenses"
Compress-Archive -Force -Path dist\waregone -DestinationPath dist\waregone-windows.zip
Write-Host "Built: dist\waregone\waregone.exe and dist\waregone-windows.zip"
