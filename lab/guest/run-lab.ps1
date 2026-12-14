# Waregone lab runner for a WINDOWS guest. Run it INSIDE the lab VM only.
#   powershell -NoProfile -ExecutionPolicy Bypass -File D:\guest\run-lab.ps1 [-PowerOff]
# It reads the sample ISO (volume label WGLAB) and writes results.json to the results disk
# (volume label WGRESULTS, FAT32). Same steps and same JSON as run_lab.py (Linux).
# To unpack archives, put 7z.exe in bin\windows on the ISO (build-samples-iso.sh --extra-bin).
param(
    [string]$IsoDir, [string]$ResultsDir,
    [string]$Work = 'C:\wglab', [string]$Bait = 'C:\wglab-test\bait',
    [int]$Files = 40, [int]$GuardTimeout = 60,
    [string]$RecoverCmd = '', [int]$RecoverTimeout = 300,
    [switch]$NoGuard, [switch]$Real, [switch]$PowerOff
)
$ErrorActionPreference = 'Stop'
$Marker = '.wg-lab-testfolder'
function Log($m) { Write-Host ("[lab {0}] {1}" -f (Get-Date -Format HH:mm:ss), $m) }
function Sha($p) { (Get-FileHash -Algorithm SHA256 -LiteralPath $p).Hash.ToLower() }

# 1. No network adapter is allowed.
$nics = @(Get-NetAdapter -ErrorAction SilentlyContinue)
if ($nics.Count -gt 0) { throw "STOP: this guest has network adapters: $($nics.Name -join ', '). The lab VM must have none." }

function Find-Drive($label, $given) {
    if ($given) { return $given }
    $v = Get-Volume | Where-Object { $_.FileSystemLabel -eq $label -and $_.DriveLetter } | Select-Object -First 1
    if (-not $v) { throw "STOP: no volume with label $label" }
    return "$($v.DriveLetter):\"
}
$iso = Find-Drive 'WGLAB' $IsoDir
$resDir = Find-Drive 'WGRESULTS' $ResultsDir
$manifest = Get-Content -Raw -LiteralPath (Join-Path $iso 'manifest.json') | ConvertFrom-Json
if ($Real -and -not $manifest.allow_real) { throw 'STOP: -Real needs an ISO built with --allow-real' }

if (Test-Path $Work) { Remove-Item -Recurse -Force $Work }
New-Item -ItemType Directory -Force "$Work\bin", "$Work\samples", "$Work\wg-home" | Out-Null
foreach ($n in 'wg.exe', 'wg-agent.exe') {
    $src = Join-Path $iso "bin\windows\$n"
    if (-not (Test-Path $src)) { throw "STOP: $src is missing on the ISO" }
    Copy-Item $src "$Work\bin\$n"
}
$wg = "$Work\bin\wg.exe"; $agentExe = "$Work\bin\wg-agent.exe"
$env:WAREGONE_HOME = "$Work\wg-home"
$out = [ordered]@{
    schema = 1; guest_os = 'windows'; wg_version = ((& $wg --version) -join ' ')
    started = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); real_run = [bool]$Real
    scan = @(); guard = @(); errors = @()
}
$password = $manifest.archive_password

function Expand-Sample($e, $setName) {
    $dest = "$Work\samples\$setName"; New-Item -ItemType Directory -Force $dest | Out-Null
    $src = Join-Path $iso "samples\$setName\$($e.file)"
    if ($e.archived) {
        $7z = Join-Path $iso 'bin\windows\7z.exe'
        if (-not (Test-Path $7z)) { Log '7z.exe missing on the ISO'; return $null }
        & $7z x "-p$password" -y "-o$dest" -- $src | Out-Null
        if ($LASTEXITCODE -ne 0) { return $null }
    } else { Copy-Item $src "$dest\$($e.name)" }
    $p = Join-Path $dest $e.name
    if (Test-Path $p) { return $p } else { return $null }
}

function New-Bait {
    if (Test-Path $Bait) { Remove-Item -Recurse -Force $Bait }
    New-Item -ItemType Directory -Force "$Bait\docs" | Out-Null
    Set-Content -LiteralPath "$Bait\$Marker" -Value 'Waregone lab test folder. Safe to delete.'
    $heads = @{ '.txt' = ''; '.csv' = ''; '.md' = ''; '.pdf' = "%PDF-1.4`n"; '.rtf' = "{\rtf1\ansi`n" }
    $exts = @('.txt', '.csv', '.md', '.pdf', '.rtf')
    $base = @{}
    for ($i = 0; $i -lt $Files; $i++) {
        $ext = $exts[$i % 5]; $sub = if ($i % 2) { 'docs\' } else { '' }
        $rel = "$sub" + ('file{0:000}{1}' -f $i, $ext)
        $text = $heads[$ext] + ((1..(20 + $i * 3) | ForEach-Object { "Lab bait file $i. The quick brown fox jumps over the lazy dog.`n" }) -join '')
        [IO.File]::WriteAllText("$Bait\$rel", $text, [Text.Encoding]::ASCII)
        $base[$rel] = Sha "$Bait\$rel"
    }
    return $base
}

function Get-Alerts($after) {
    try { return @(((& $agentExe alerts --json --after $after) | ConvertFrom-Json).events) } catch { return @() }
}

function Invoke-Guard($setName, $e, $path) {
    $real = ($setName -eq 'ransom-real')
    $base = New-Bait
    $res = [ordered]@{ set = $setName; name = $e.name; sha256 = $e.sha256; detected = $false; time_to_detect_s = $null
        event_kind = $null; files_total = $base.Count; files_lost = $null; files_recovered = $null
        timed_out = $false; exit_code = $null; agent_started = $false }
    $agent = Start-Process -FilePath $agentExe -ArgumentList @('run', '--path', $Bait, '--response', 'kill', '--quiet') `
        -PassThru -WindowStyle Hidden -RedirectStandardOutput "$Work\agent.log" -RedirectStandardError "$Work\agent.err"
    $ready = $false
    for ($i = 0; $i -lt 60 -and -not $ready; $i++) {
        Start-Sleep -Milliseconds 500
        if ($agent.HasExited) { break }
        & $agentExe status --json *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true }
    }
    if (-not $ready) { $res.error = 'agent did not start'; if (-not $agent.HasExited) { $agent.Kill() }; return $res }
    Start-Sleep -Milliseconds 1500
    $res.agent_started = $true
    $t0 = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0
    if ($real) { $p = Start-Process -FilePath $path -PassThru -WindowStyle Hidden }
    elseif ($path -like '*.ps1') {
        $p = Start-Process powershell -ArgumentList @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $path, '-TestDir', $Bait) -PassThru -WindowStyle Hidden
    } else { $p = Start-Process -FilePath $path -ArgumentList @($Bait) -PassThru -WindowStyle Hidden }
    $seq = 0; $deadline = (Get-Date).AddSeconds($GuardTimeout)
    $scanEvents = {
        foreach ($ev in (Get-Alerts $seq)) {
            if ($ev.seq -gt $seq) { $seq = [int]$ev.seq }
            if (($ev.kind -in 'mass_encryption', 'canary_touched') -and -not $res.detected) {
                $res.detected = $true; $res.event_kind = $ev.kind
                $et = if ($ev.time) { [double]$ev.time } else { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000.0 }
                $res.time_to_detect_s = [math]::Round([math]::Max(0.0, $et - $t0), 3)
            }
        }
    }
    while ((Get-Date) -lt $deadline) { . $scanEvents; if ($p.HasExited) { break }; Start-Sleep -Milliseconds 200 }
    Start-Sleep -Seconds 2; . $scanEvents
    if (-not $p.HasExited) { $res.timed_out = $true; $p.Kill() }
    $res.exit_code = $p.ExitCode
    & $agentExe stop *> $null
    if (-not $agent.WaitForExit(10000)) { $agent.Kill() }
    $lost = @($base.Keys | Where-Object { -not (Test-Path "$Bait\$_") -or (Sha "$Bait\$_") -ne $base[$_] })
    $res.files_lost = $lost.Count
    if ($RecoverCmd) {
        $o = "$Work\recovered"; if (Test-Path $o) { Remove-Item -Recurse -Force $o }; New-Item -ItemType Directory $o | Out-Null
        if ($lost.Count -gt 0) {
            $cmd = $RecoverCmd.Replace('{bait}', $Bait).Replace('{out}', $o)
            $rp = Start-Process cmd -ArgumentList @('/c', $cmd) -PassThru -WindowStyle Hidden
            if (-not $rp.WaitForExit($RecoverTimeout * 1000)) { $rp.Kill(); $res.recover_timed_out = $true }
        }
        $pool = @{}; Get-ChildItem -Recurse -File $o -ErrorAction SilentlyContinue | ForEach-Object { $pool[(Sha $_.FullName)] = 1 }
        $res.files_recovered = @($lost | Where-Object { ((Test-Path "$Bait\$_") -and ((Sha "$Bait\$_") -eq $base[$_])) -or $pool.ContainsKey($base[$_]) }).Count
    }
    return $res
}

foreach ($setName in 'malware', 'clean', 'ransom', 'ransom-real') {
    $entries = @($manifest.sets.$setName)
    if ($setName -eq 'ransom-real' -and -not $Real) { if ($entries.Count) { Log 'skip ransom-real (no -Real)' }; continue }
    foreach ($e in $entries) {
        if (-not $e) { continue }
        if ($setName -eq 'ransom' -and $e.name -like '*.sh') { Log "skip $($e.name) (not for Windows)"; continue }
        Log "$setName/$($e.name)"
        $path = Expand-Sample $e $setName
        if (-not $path) { $out.errors += "$setName/$($e.name): cannot extract"; continue }
        if ((Sha $path) -ne $e.sha256) { $out.errors += "$setName/$($e.name): hash differs from the manifest"; continue }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $json = (& $wg scan --json --all --no-clamav $path) -join "`n"
        $code = $LASTEXITCODE; $sw.Stop()
        $item = $null; try { $item = @($json | ConvertFrom-Json)[0] } catch { }
        $out.scan += [ordered]@{ set = $setName; name = $e.name; sha256 = $e.sha256
            verdict = $(if ($item) { $item.verdict } else { 'error' }); score = $(if ($item) { $item.score } else { 0 })
            reasons = @($item.reasons); scan_ms = [math]::Round($sw.Elapsed.TotalMilliseconds, 1); exit_code = $code }
        if ($setName -like 'ransom*' -and -not $NoGuard) { $out.guard += Invoke-Guard $setName $e $path }
    }
}
$out.finished = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$tmp = Join-Path $resDir 'results.json.tmp'
($out | ConvertTo-Json -Depth 8) | Set-Content -LiteralPath $tmp -Encoding UTF8
Move-Item -Force $tmp (Join-Path $resDir 'results.json')
Log "results written to $resDir\results.json"
if ($PowerOff) { Stop-Computer -Force }
