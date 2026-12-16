# Install the MSI, run the programs, install the service for all users, and uninstall.
# It changes this computer: run it only on a test computer or in CI. Needs administrator rights.
$ErrorActionPreference = "Stop"
Set-Location (Join-Path $PSScriptRoot "..\..")
$msi = (Get-ChildItem dist\waregone-*-x64.msi | Select-Object -First 1).FullName
if (-not $msi) { throw "no MSI in dist: run scripts\build-msi.ps1 first" }
function Msi($mode, $log) {
    $p = Start-Process msiexec.exe -Wait -PassThru -ArgumentList $mode, "`"$msi`"", "/qn", "/norestart", "/l*v", $log
    if ($p.ExitCode -ne 0) { Get-Content $log -Tail 40; throw "msiexec $mode failed ($($p.ExitCode))" }
}
function Need($ok, $text) { if (-not $ok) { throw "FAILED: $text" } else { Write-Host "ok: $text" } }

$app = "$env:ProgramFiles\Waregone\app"
$link = "$env:ProgramData\Microsoft\Windows\Start Menu\Programs\Waregone.lnk"
Msi "/i" "msi-install.log"
Need (Test-Path "$app\waregone.exe") "the app is installed"
Need (Test-Path "$app\licenses\THIRD-PARTY.txt") "the licences are installed"
Need (Test-Path $link) "the Start menu entry exists"

& "$app\bin\wg.exe" --version
Need ($LASTEXITCODE -eq 0) "wg runs"
& "$app\bin\wg-agent.exe" --version
Need ($LASTEXITCODE -eq 0) "wg-agent runs"

$gui = Start-Process "$app\waregone.exe" -PassThru
Start-Sleep 15
Need (-not $gui.HasExited) "the app window stays open"
Stop-Process -Id $gui.Id -Force
$gui.WaitForExit()

# The uninstall must also remove the login start and the service for all users.
& "$app\bin\wg-agent.exe" service install --system
Need ($LASTEXITCODE -eq 0) "the service installs from the MSI folder"
Need ((Get-Service WaregoneAgent).Status -eq "Running") "the service runs"
& "$app\bin\wg-agent.exe" service install
Need ($LASTEXITCODE -eq 0) "the login start installs"

Msi "/x" "msi-uninstall.log"
Need (-not (Test-Path "$env:ProgramFiles\Waregone")) "the program folder is gone"
Need (-not (Test-Path $link)) "the Start menu entry is gone"
Need (-not (Get-Service WaregoneAgent -ErrorAction SilentlyContinue)) "the service is gone"
$run = Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue
Need (-not $run.WaregoneAgent) "the login start is gone"
Write-Host "MSI test passed"
