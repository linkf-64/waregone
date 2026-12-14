# SAFE fake ransomware for the Waregone lab (Windows guest).
# It changes files ONLY in the test folder that you give as argument.
# The folder must hold the marker file .wg-lab-testfolder. Without it, the script stops.
# It keeps no key: "encryption" means random bytes. It sends nothing anywhere.
#   fake-ransom.ps1 -TestDir C:\LabBait [-DelayMs 100]
param([Parameter(Mandatory = $true)][string]$TestDir, [int]$DelayMs = 100)
$ErrorActionPreference = 'Stop'
$marker = '.wg-lab-testfolder'
if (-not (Test-Path -LiteralPath $TestDir -PathType Container)) { Write-Error 'need a test folder'; exit 2 }
$item = Get-Item -LiteralPath $TestDir -Force
if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { Write-Error 'refuse a link'; exit 2 }
if (-not (Test-Path -LiteralPath (Join-Path $TestDir $marker))) { Write-Error "marker $marker missing, refuse"; exit 2 }
$full = $item.FullName.TrimEnd('\')
if ($full.Length -le 3 -or $full -ieq $env:SystemRoot -or $full -ieq $env:USERPROFILE) { Write-Error "refuse $full"; exit 2 }
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
Get-ChildItem -LiteralPath $full -Recurse -File -Force |
    Where-Object { $_.Name -ne $marker -and $_.Extension -ne '.locked' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } |
    Sort-Object FullName | ForEach-Object {
        $bytes = New-Object byte[] ([int]$_.Length)
        $rng.GetBytes($bytes)
        [IO.File]::WriteAllBytes($_.FullName, $bytes)
        Rename-Item -LiteralPath $_.FullName -NewName ($_.Name + '.locked')
        Start-Sleep -Milliseconds $DelayMs
    }
Set-Content -LiteralPath (Join-Path $full 'README_FAKE_RANSOM.txt') -Value 'All your test files are encrypted (this is a lab simulation).'
