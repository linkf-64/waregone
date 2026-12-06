<#
.SYNOPSIS
  Waregone self-test for a fresh Windows 10/11 PC. Compatible with Windows PowerShell 5.1.

.DESCRIPTION
  What this script does, in order:
    1. Looks for Python 3.10, 3.11 or 3.12. It does NOT install Python. It prints a hint if none is found.
    2. Makes a virtual environment in a work folder (default: a new folder in %TEMP%).
    3. Installs Waregone from the repository folder with the extras [all,dev] (pip, inside the venv only).
    4. Runs "waregone selftest --json". If this shell is elevated (Administrator), the
       Administrator-only features are tested as well. The report says which case it was.
    5. Runs "pytest -q" in the repository folder.
    6. Writes ONE report file (text summary + JSON) that you can send back.

  What this script does NOT do:
    - It does not change system settings, the registry, the execution policy, PATH or Defender.
    - It does not install Python, a service, a scheduled task or a driver.
    - It writes only to the work folder, the report folder and the repository folder
      (pip creates a *.egg-info folder and pytest creates .pytest_cache there).

  Start it like this (the -ExecutionPolicy flag applies to this one process only):
    powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\windows-selftest.ps1

.PARAMETER RepoPath
  The Waregone repository folder. Default: the parent of the folder that holds this script.
.PARAMETER WorkDir
  Folder for the virtual environment and logs. Default: %TEMP%\waregone-selftest-<time>.
.PARAMETER ReportDir
  Folder for the report file. Default: your Desktop, or the current folder if there is none.
.PARAMETER PythonExe
  Full path of a python.exe to use (must be version 3.10 to 3.12).
.PARAMETER Probe
  Also run the decoy process-monitor test (adds about 10 seconds).
.PARAMETER SkipPytest
  Do not run pytest.
.PARAMETER KeepWorkDir
  Do not delete the work folder at the end (the venv is big). Logs are always put in the report.
#>
[CmdletBinding()]
param(
    [string]$RepoPath,
    [string]$WorkDir,
    [string]$ReportDir,
    [string]$PythonExe,
    [switch]$Probe,
    [switch]$SkipPytest,
    [switch]$KeepWorkDir
)

$ErrorActionPreference = 'Stop'
$ScriptVersion = '1.0'
$started = Get-Date
$stamp = $started.ToString('yyyyMMdd-HHmmss')

# ---------------------------------------------------------------- helpers

function Write-Step([string]$text) { Write-Host ''; Write-Host "== $text" -ForegroundColor Cyan }
function Write-Note([string]$text) { Write-Host "   $text" }

function Test-Elevated {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# Run a program, write stdout/stderr to files, return exit code and timing.
# Start-Process with redirected files is the safe way in PowerShell 5.1: native stderr
# text does not become a PowerShell error.
function Invoke-Logged {
    param([string]$Exe, [string[]]$ArgList, [string]$Log, [string]$WorkingDirectory)
    $quoted = $ArgList | ForEach-Object { if ($_ -match '[\s"]') { '"' + ($_ -replace '"', '\"') + '"' } else { $_ } }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $p = Start-Process -FilePath $Exe -ArgumentList ($quoted -join ' ') -WorkingDirectory $WorkingDirectory `
        -RedirectStandardOutput "$Log.out" -RedirectStandardError "$Log.err" -NoNewWindow -Wait -PassThru
    $sw.Stop()
    return [pscustomobject]@{ ExitCode = $p.ExitCode; Seconds = [math]::Round($sw.Elapsed.TotalSeconds, 1) }
}

function Read-Tail([string]$path, [int]$lines = 40) {
    if (-not (Test-Path -LiteralPath $path)) { return '' }
    return ((Get-Content -LiteralPath $path -Tail $lines -ErrorAction SilentlyContinue) -join "`n")
}

# Python version as "major.minor", or $null if this is not a working Python.
function Get-PyVersion([string]$exe, [string[]]$pre) {
    try {
        $out = & $exe @pre -c "import sys; print('%d.%d' % sys.version_info[:2])" 2>$null
        if ($LASTEXITCODE -eq 0 -and $out -match '^\d+\.\d+$') { return $out.Trim() }
    } catch { }
    return $null
}

function Test-SupportedPy([string]$v) {
    if (-not $v) { return $false }
    $parts = $v.Split('.')
    return ([int]$parts[0] -eq 3 -and [int]$parts[1] -ge 10 -and [int]$parts[1] -le 12)
}

# ---------------------------------------------------------------- setup

if (-not $RepoPath) { $RepoPath = Split-Path -Parent (Split-Path -Parent $MyInvocation.MyCommand.Path) }
$RepoPath = (Resolve-Path -LiteralPath $RepoPath).Path
if (-not (Test-Path -LiteralPath (Join-Path $RepoPath 'pyproject.toml'))) {
    Write-Host "ERROR: $RepoPath is not the Waregone folder (no pyproject.toml)." -ForegroundColor Red
    exit 2
}
if (-not $WorkDir) { $WorkDir = Join-Path $env:TEMP "waregone-selftest-$stamp" }
if (-not $ReportDir) {
    $desk = [Environment]::GetFolderPath('Desktop')
    if ($desk -and (Test-Path -LiteralPath $desk)) { $ReportDir = $desk } else { $ReportDir = (Get-Location).Path }
}
New-Item -ItemType Directory -Force -Path $WorkDir | Out-Null
New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null
$ReportFile = Join-Path $ReportDir "waregone-windows-report-$stamp.txt"

# Child processes: UTF-8 output, no Waregone data in the real user profile.
$env:PYTHONUTF8 = '1'
$env:PYTHONIOENCODING = 'utf-8'
$env:PIP_DISABLE_PIP_VERSION_CHECK = '1'
$env:QT_QPA_PLATFORM = 'offscreen'
$env:WAREGONE_HOME = Join-Path $WorkDir 'waregone-home'
New-Item -ItemType Directory -Force -Path $env:WAREGONE_HOME | Out-Null

$elevated = Test-Elevated
$os = Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue
$steps = New-Object System.Collections.ArrayList
$problems = New-Object System.Collections.ArrayList

Write-Host 'Waregone Windows self-test' -ForegroundColor Green
Write-Note "Repository : $RepoPath"
Write-Note "Work folder: $WorkDir"
Write-Note "Elevated   : $elevated"
if (-not $elevated) {
    Write-Note 'This shell is NOT elevated. Administrator-only checks will be skipped.'
    Write-Note 'Run the script again from "Run as administrator" to test those too.'
}

# ---------------------------------------------------------------- 1. Python

Write-Step '1. Looking for Python 3.10 to 3.12'
$pyExe = $null
$pyPre = @()
$pyVer = $null
$candidates = @()
if ($PythonExe) { $candidates += , @($PythonExe, @()) }
foreach ($v in '3.12', '3.11', '3.10') { $candidates += , @('py', @("-$v")) }
$candidates += , @('python', @())
$candidates += , @('python3', @())
foreach ($c in $candidates) {
    if (-not (Get-Command $c[0] -ErrorAction SilentlyContinue)) { continue }
    $v = Get-PyVersion $c[0] $c[1]
    if (Test-SupportedPy $v) { $pyExe = $c[0]; $pyPre = $c[1]; $pyVer = $v; break }
}
if (-not $pyExe) {
    Write-Host 'ERROR: no Python 3.10, 3.11 or 3.12 found.' -ForegroundColor Red
    Write-Host '  Install one yourself, then run this script again:'
    Write-Host '    winget install Python.Python.3.12'
    Write-Host '  or download it from https://www.python.org/downloads/windows/'
    Write-Host '  (tick "Add python.exe to PATH" or use the "py" launcher).'
    Write-Host '  The Microsoft Store "python" shortcut does not count: install the real Python.'
    exit 3
}
Write-Note "Using Python $pyVer ($pyExe $($pyPre -join ' '))"

# ---------------------------------------------------------------- 2. venv

Write-Step '2. Making the virtual environment'
$venv = Join-Path $WorkDir 'venv'
$r = Invoke-Logged -Exe $pyExe -ArgList ($pyPre + @('-m', 'venv', $venv)) -Log (Join-Path $WorkDir 'venv') -WorkingDirectory $WorkDir
[void]$steps.Add([pscustomobject]@{ name = 'venv'; exit = $r.ExitCode; seconds = $r.Seconds })
$venvPy = Join-Path $venv 'Scripts\python.exe'
if ($r.ExitCode -ne 0 -or -not (Test-Path -LiteralPath $venvPy)) {
    [void]$problems.Add('venv creation failed: ' + (Read-Tail (Join-Path $WorkDir 'venv.err') 10))
}

# ---------------------------------------------------------------- 3. install

$installed = $false
if ($problems.Count -eq 0) {
    Write-Step '3. Installing Waregone with [all,dev] (this can take a few minutes)'
    $spec = "$RepoPath[all,dev]"
    $r = Invoke-Logged -Exe $venvPy -ArgList @('-m', 'pip', 'install', '--disable-pip-version-check', '-e', $spec) `
        -Log (Join-Path $WorkDir 'pip') -WorkingDirectory $RepoPath
    [void]$steps.Add([pscustomobject]@{ name = 'pip install'; exit = $r.ExitCode; seconds = $r.Seconds })
    if ($r.ExitCode -ne 0) {
        [void]$problems.Add('pip install failed: ' + (Read-Tail (Join-Path $WorkDir 'pip.err') 15))
    } else { $installed = $true }
}

# ---------------------------------------------------------------- 4. selftest

$selftest = $null
$selftestRaw = ''
if ($installed) {
    Write-Step ('4. Running waregone selftest' + $(if ($elevated) { ' (elevated)' } else { ' (normal user)' }))
    $stArgs = @('-m', 'waregone', 'selftest', '--json')
    if ($Probe) { $stArgs += '--probe' }
    $r = Invoke-Logged -Exe $venvPy -ArgList $stArgs -Log (Join-Path $WorkDir 'selftest') -WorkingDirectory $WorkDir
    [void]$steps.Add([pscustomobject]@{ name = 'selftest'; exit = $r.ExitCode; seconds = $r.Seconds })
    $selftestRaw = (Get-Content -LiteralPath (Join-Path $WorkDir 'selftest.out') -Raw -Encoding UTF8 -ErrorAction SilentlyContinue)
    try { $selftest = $selftestRaw | ConvertFrom-Json } catch {
        [void]$problems.Add('selftest output is not valid JSON: ' + (Read-Tail (Join-Path $WorkDir 'selftest.err') 15))
    }
    if ($selftest) {
        foreach ($x in $selftest.results) {
            $color = 'Gray'
            if ($x.status -eq 'PASS') { $color = 'Green' } elseif ($x.status -eq 'FAIL') { $color = 'Red' } else { $color = 'Yellow' }
            Write-Host ("   [{0}] {1}  {2}" -f $x.status, $x.name, $x.detail) -ForegroundColor $color
        }
    }
    # Also record what the sensor backends say (Windows ETW needs Administrator).
    $r2 = Invoke-Logged -Exe $venvPy -ArgList @('-m', 'waregone', 'sensor', '--list') -Log (Join-Path $WorkDir 'sensor') -WorkingDirectory $WorkDir
    [void]$steps.Add([pscustomobject]@{ name = 'sensor --list'; exit = $r2.ExitCode; seconds = $r2.Seconds })
}

# ---------------------------------------------------------------- 5. pytest

$pytestInfo = $null
if ($installed -and -not $SkipPytest) {
    Write-Step '5. Running pytest -q (this can take a minute or two)'
    $r = Invoke-Logged -Exe $venvPy -ArgList @('-m', 'pytest', '-q', '-p', 'no:cacheprovider') `
        -Log (Join-Path $WorkDir 'pytest') -WorkingDirectory $RepoPath
    [void]$steps.Add([pscustomobject]@{ name = 'pytest'; exit = $r.ExitCode; seconds = $r.Seconds })
    $tail = Read-Tail (Join-Path $WorkDir 'pytest.out') 60
    $summaryLine = ($tail -split "`n" | Where-Object { $_ -match '\b(passed|failed|error)' } | Select-Object -Last 1)
    $pytestInfo = [pscustomobject]@{ exit = $r.ExitCode; summary = $summaryLine; tail = $tail }
    Write-Note ("pytest: " + $summaryLine)
}

# ---------------------------------------------------------------- 6. report

Write-Step '6. Writing the report'
$report = [ordered]@{
    script_version = $ScriptVersion
    started        = $started.ToString('s')
    finished       = (Get-Date).ToString('s')
    elevated       = $elevated
    windows        = if ($os) { "$($os.Caption) $($os.Version) build $($os.BuildNumber)" } else { 'unknown' }
    culture        = (Get-Culture).Name
    ps_version     = $PSVersionTable.PSVersion.ToString()
    python         = $pyVer
    repo           = $RepoPath
    steps          = $steps
    problems       = $problems
    selftest       = $selftest
    pytest         = $pytestInfo
    pip_error_tail = Read-Tail (Join-Path $WorkDir 'pip.err') 15
    selftest_stderr_tail = Read-Tail (Join-Path $WorkDir 'selftest.err') 20
    sensor_list    = Read-Tail (Join-Path $WorkDir 'sensor.out') 10
}

$text = New-Object System.Text.StringBuilder
[void]$text.AppendLine('WAREGONE WINDOWS SELF-TEST REPORT')
[void]$text.AppendLine("Windows : $($report.windows)  (culture $($report.culture), PowerShell $($report.ps_version))")
[void]$text.AppendLine("Python  : $pyVer     Elevated: $elevated")
[void]$text.AppendLine('')
[void]$text.AppendLine('STEPS')
foreach ($s in $steps) { [void]$text.AppendLine(("  {0,-14} exit {1}  {2} s" -f $s.name, $s.exit, $s.seconds)) }
if ($problems.Count -gt 0) {
    [void]$text.AppendLine(''); [void]$text.AppendLine('PROBLEMS')
    foreach ($p in $problems) { [void]$text.AppendLine("  $p") }
}
if ($selftest) {
    [void]$text.AppendLine(''); [void]$text.AppendLine('SELFTEST')
    foreach ($x in $selftest.results) { [void]$text.AppendLine(("  [{0}] {1}: {2}" -f $x.status, $x.name, $x.detail)) }
    [void]$text.AppendLine(("  PASS {0}  FAIL {1}  SKIP {2}" -f $selftest.summary.PASS, $selftest.summary.FAIL, $selftest.summary.SKIP))
}
if ($pytestInfo) {
    [void]$text.AppendLine(''); [void]$text.AppendLine("PYTEST: $($pytestInfo.summary)")
    if ($pytestInfo.exit -ne 0) { [void]$text.AppendLine($pytestInfo.tail) }
}
[void]$text.AppendLine('')
[void]$text.AppendLine('----- JSON REPORT BEGIN -----')
[void]$text.AppendLine(($report | ConvertTo-Json -Depth 8))
[void]$text.AppendLine('----- JSON REPORT END -----')
Set-Content -LiteralPath $ReportFile -Value $text.ToString() -Encoding UTF8

if (-not $KeepWorkDir) {
    try { Remove-Item -LiteralPath $WorkDir -Recurse -Force -ErrorAction Stop } catch {
        Write-Note "Could not remove $WorkDir (delete it yourself): $($_.Exception.Message)"
    }
} else { Write-Note "Work folder kept: $WorkDir" }

Write-Host ''
Write-Host "Report file: $ReportFile" -ForegroundColor Green
Write-Host 'Send this one file back. It holds no file contents from your PC, only test results.'

$fail = 0
if ($selftest) { $fail = [int]$selftest.summary.FAIL }
if ($problems.Count -gt 0 -or $fail -gt 0 -or ($pytestInfo -and $pytestInfo.exit -ne 0)) { exit 1 }
exit 0
