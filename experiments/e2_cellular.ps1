# E2 over cellular (2026-12-03): rerun the batch 1 provider/model matrix (reports/batch1_findings.md)
# through iPhone USB tethering, with the same client parameters as the wired e2_* runs.
#
# Run it from a standalone PowerShell window with VS Code fully closed (Claude Code keeps a TCP keep-alive
# going every ~1 s, which would hold the radio awake):
#   powershell -ExecutionPolicy Bypass -File "C:\Users\user\Desktop\API trace\experiments\e2_cellular.ps1"
#
# Steps: checks -> settle -> idle baseline capture -> 7 models x 6 prompts x 3 repeats (record.py)
#        -> DRX sim, model comparison and RTT probe.
# Output: captures\<ts>_e2c_*, reports\e2c_*.csv/png, and a log at captures\<ts>_e2c_run.log.
# Spend is capped by budget.json; wired E2 used ~156k output tokens. Models that use the most tokens run
# last, so the per-run worst-case check (18 x 4096) still passes near the end of the budget.
param(
    [int]$SettleSeconds = 15,
    [int]$BaselineSeconds = 60
)
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$py = Join-Path $root '.venv\Scripts\python.exe'
$dumpcap = 'C:\Program Files\Wireshark\dumpcap.exe'
$env:PYTHONUNBUFFERED = '1'
$env:PYTHONIOENCODING = 'utf-8'
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8

$t0 = Get-Date
$log = Join-Path $root ("captures\{0:yyyyMMdd_HHmmss}_e2c_run.log" -f $t0)
New-Item -ItemType Directory -Force (Join-Path $root 'captures') | Out-Null

function Log([string]$line) {
    Write-Host $line
    Add-Content -Path $log -Value $line -Encoding UTF8
}

# Run a native command, show its output and append it to the log.
function Run([string]$exe, [string[]]$argList) {
    & $exe @argList 2>&1 | ForEach-Object { Log "$_" }
}

function TcpOwners([string]$path) {
    $procs = @{}; Get-Process | ForEach-Object { $procs[$_.Id] = $_.ProcessName }
    Get-NetTCPConnection -ErrorAction SilentlyContinue |
        Where-Object { $_.LocalAddress -eq $script:localIp } |
        ForEach-Object { "{0}`t{1}`t{2}`t{3}`t{4}" -f $_.LocalPort, $_.RemoteAddress, $_.RemotePort, $_.State, $procs[[int]$_.OwningProcess] } |
        Set-Content -Path $path -Encoding UTF8
}

# ---------------------------------------------------------------- checks
Log "===== E2 cellular  $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss') ====="
$route = Find-NetRoute -RemoteIPAddress 8.8.8.8 -ErrorAction SilentlyContinue | Select-Object -First 1
if (-not $route) { Log "ERROR: no route to the internet."; exit 1 }
$adapter = Get-NetAdapter -InterfaceIndex $route.InterfaceIndex
$script:localIp = $route.IPAddress
Log "default route: $($adapter.Name) / $($adapter.InterfaceDescription) / $($route.IPAddress)"
if ($adapter.InterfaceDescription -notmatch 'Apple Mobile Device') {
    Log "ERROR: the default route is not the iPhone USB adapter. Unplug Ethernet / turn off Wi-Fi and retry."
    exit 1
}
$device = "\Device\NPF_$($adapter.InterfaceGuid)"
if (-not (Test-Path $dumpcap)) { Log "ERROR: dumpcap not found at $dumpcap"; exit 1 }

$remaining = & $py -c "import json; c=json.load(open('budget.json'))['max_output_tokens']; u=sum(json.loads(l)['output_tokens'] or 0 for l in open('captures/usage_ledger.jsonl', encoding='utf-8')); print(c-u)"
Log "output-token budget remaining: $remaining (wired E2 used about 156000)"
if ([int]$remaining -lt 170000) {
    Log "WARNING: less than 170000 tokens left; the last models may be refused. Raise max_output_tokens in budget.json if needed."
}

$noisy = Get-Process -ErrorAction SilentlyContinue |
    Where-Object { $_.ProcessName -match '^(Code|claude|codex|agy|OneDrive|chrome|msedge|Teams|ms-teams|Discord|Spotify|LINE)$' } |
    Group-Object ProcessName | ForEach-Object { "$($_.Name) x$($_.Count)" }
if ($noisy) {
    Log ""
    Log "WARNING: these programs are running and may send background traffic:"
    Log ("  " + ($noisy -join ', '))
    Log "  Close VS Code (Code/claude/codex) completely. Pause OneDrive sync if you can."
}
Write-Host ""
Write-Host "iPhone checklist: Low Data Mode ON (Settings > Cellular > Cellular Data Options), other apps closed,"
Write-Host "keep the phone plugged in, and do not use the phone or this PC during the test (about 40 minutes)."
Write-Host "Write down 4G/5G and signal bars now, and tell Claude afterwards."
Read-Host "Press Enter to start (Ctrl+C to abort)" | Out-Null

# ---------------------------------------------------------------- settle + idle baseline
Log ""
Log "settling for $SettleSeconds s ..."
Start-Sleep -Seconds $SettleSeconds
$bg = Join-Path $root ("captures\{0:yyyyMMdd_HHmmss}_e2c_bg_idle{1}" -f (Get-Date), $BaselineSeconds)
New-Item -ItemType Directory -Force $bg | Out-Null
Log "===== idle baseline: $BaselineSeconds s on $device  $(Get-Date -Format HH:mm:ss) ====="
Run $dumpcap @('-q', '-i', $device, '-a', "duration:$BaselineSeconds", '-w', (Join-Path $bg 'bg.pcapng'))
TcpOwners (Join-Path $bg 'tcp_owners.tsv')

# ---------------------------------------------------------------- E2 matrix (same client parameters as wired e2_*)
$matrix = @(
    @('openai',    'gpt-5.4-nano'),
    @('gemini',    'gemma-4-31b-it'),
    @('anthropic', 'claude-haiku-5-5'),
    @('openai',    'gpt-5.5'),
    @('anthropic', 'claude-opus-5-5'),
    @('gemini',    'gemini-3.5-flash'),
    @('gemini',    'gemini-pro-latest')
)
foreach ($m in $matrix) {
    Log ""
    Log "===== e2c_$($m[1])  $(Get-Date -Format HH:mm:ss) ====="
    Run $py @('record.py', '--name', "e2c_$($m[1])", '--iface', $device, '--pre-idle', '2', '--post-idle', '5',
              '--note', 'iPhone USB tethering', '--',
              '--provider', $m[0], '--model', $m[1], '--prompt-file', 'prompts\sample_prompts.txt',
              '--repeat', '3', '--interval', '3', '--max-tokens', '4096', '--label', "e2c $($m[1]) (iPhone USB)")
}

# ---------------------------------------------------------------- analysis
$dirs = Get-ChildItem (Join-Path $root 'captures') -Directory -Filter '*_e2c_*' |
    Where-Object { $_.CreationTime -ge $t0 -and $_.Name -notmatch 'bg_idle' } | Sort-Object Name | ForEach-Object { $_.FullName }
Log ""
Log "===== analysis: $($dirs.Count) sessions  $(Get-Date -Format HH:mm:ss) ====="
if ($dirs.Count -gt 0) {
    Run $py (@('tools\drx_sim.py') + $dirs + @('--plot', '--out', 'reports\e2c_drx.csv'))
    Run $py (@('tools\compare_sessions.py') + $dirs + @('--out', 'reports\e2c_models'))
    Run $py (@('tools\rtt_probe.py', $bg) + $dirs + @('--out', 'reports\e2c_rtt_probe.csv'))
}
Log ""
Log "===== done $(Get-Date -Format HH:mm:ss)  log: $log ====="
Write-Host "You can reopen VS Code now and tell Claude the test is finished."
