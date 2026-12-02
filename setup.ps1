# Creates the Python venv and checks capture prerequisites. Does not need admin.
# Usage:  powershell -ExecutionPolicy Bypass -File .\setup.ps1
$ErrorActionPreference = 'Continue'
$root = $PSScriptRoot
$venvPy = Join-Path $root '.venv\Scripts\python.exe'

if (-not (Test-Path $venvPy)) {
    Write-Host '[setup] creating .venv ...'
    python -m venv (Join-Path $root '.venv')
    if ($LASTEXITCODE -ne 0) { Write-Error 'venv creation failed'; exit 1 }
}
Write-Host '[setup] installing Python packages ...'
& $venvPy -m pip install --disable-pip-version-check -q -r (Join-Path $root 'requirements.txt')
if ($LASTEXITCODE -ne 0) { Write-Error 'pip install failed'; exit 1 }

New-Item -ItemType Directory -Force (Join-Path $root 'captures') | Out-Null

Write-Host ''
Write-Host '[check] tools'
function Show-Tool($name, $path) {
    if ($path) { Write-Host ("  OK   {0,-10} {1}" -f $name, $path) }
    else       { Write-Host ("  --   {0,-10} not found" -f $name) }
}
Show-Tool 'python'   $venvPy
Show-Tool 'pktmon'   (Get-Command pktmon -ErrorAction SilentlyContinue).Source
Show-Tool 'mitmdump' (Get-Command mitmdump -ErrorAction SilentlyContinue).Source
$dc = 'C:\Program Files\Wireshark\dumpcap.exe'
Show-Tool 'dumpcap' $(if (Test-Path $dc) { $dc } else { $null })
$np = "$env:SystemRoot\System32\Npcap"
Show-Tool 'npcap' $(if (Test-Path $np) { $np } else { $null })
Show-Tool 'adb'      (Get-Command adb -ErrorAction SilentlyContinue).Source

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
Write-Host ''
Write-Host "[check] running as admin: $isAdmin  (packet capture via pktmon needs an elevated PowerShell)"

Write-Host '[check] API keys present (values not shown):'
foreach ($k in 'OPENAI_API_KEY', 'ANTHROPIC_API_KEY', 'GEMINI_API_KEY') {
    $set = [bool][Environment]::GetEnvironmentVariable($k)
    Write-Host ("  {0,-18} {1}" -f $k, $(if ($set) { 'set' } else { 'not set' }))
}
Write-Host ''
Write-Host '[setup] done. See README.md for recording workflows.'
