# Batch 2 (2026-12-02): rerun the (model, prompt) pairs that hit --max-tokens 4096 in batch 1,
# with a 16000-token cap so the streams finish. Still bounded by budget.json.
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$py = Join-Path $root '.venv\Scripts\python.exe'

function Rec([string]$name, [string[]]$clientArgs) {
    Write-Host ""
    Write-Host "===== $name  $(Get-Date -Format HH:mm:ss) ====="
    & $py record.py --name $name --pre-idle 2 --post-idle 5 -- @clientArgs
}

$code = 'Write a Python function that parses Server-Sent Events from a byte stream, with comments.'
$tcp = 'Write a 150-word summary of how TCP congestion control works.'
$long = @('--repeat', '3', '--interval', '3', '--max-tokens', '16000')
foreach ($m in @(@('anthropic', 'claude-haiku-5-5'), @('anthropic', 'claude-opus-5-5'),
                 @('openai', 'gpt-5.5'), @('gemini', 'gemini-3.5-flash'))) {
    Rec "e2b_code_$($m[1])" (@('--provider', $m[0], '--model', $m[1], '--prompt', $code) + $long)
}
Rec 'e2b_tcp_gemini-pro-latest' (@('--provider', 'gemini', '--model', 'gemini-pro-latest', '--prompt', $tcp) + $long)
Write-Host ""
Write-Host "===== batch done $(Get-Date -Format HH:mm:ss) ====="
