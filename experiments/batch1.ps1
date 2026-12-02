# Batch 1 (2026-12-02), wired Ethernet, PC-side SSE characterisation (not DRX).
#   E1  OpenAI obfuscation padding on vs off      (gpt-5.4-nano, 5 + 5 requests)
#   E3  friend-like Gemma: new connection per request, maxOutputTokens 300 (5 requests)
#   E2  provider/model matrix: sample_prompts x 3 repeats (18 requests per model)
# Spend is capped globally by budget.json (output tokens incl. thinking) and per
# request by --max-tokens; the client refuses any run whose worst case exceeds what is left.
$ErrorActionPreference = 'Continue'
$root = Split-Path $PSScriptRoot -Parent
Set-Location $root
$py = Join-Path $root '.venv\Scripts\python.exe'

function Rec([string]$name, [string[]]$clientArgs) {
    Write-Host ""
    Write-Host "===== $name  $(Get-Date -Format HH:mm:ss) ====="
    & $py record.py --name $name --pre-idle 2 --post-idle 5 -- @clientArgs
}

# E1: OpenAI obfuscation padding
$med = @('--prompt-file', 'prompts\medium_prompt.txt', '--repeat', '5', '--interval', '3', '--max-tokens', '4096')
Rec 'e1_openai_obf_on'  (@('--provider', 'openai', '--model', 'gpt-5.4-nano') + $med)
Rec 'e1_openai_obf_off' (@('--provider', 'openai', '--model', 'gpt-5.4-nano') + $med + @('--extra-body', '@experiments\no_obfuscation.json'))

# E3: friend-like Gemma conditions
Rec 'e3_gemma_friendlike' @('--provider', 'gemini', '--model', 'gemma-4-31b-it', '--prompt-file', 'prompts\short_prompt.txt',
                            '--repeat', '5', '--interval', '5', '--max-tokens', '300', '--new-conn')

# E2: provider/model matrix
$matrix = @(
    @('anthropic', 'claude-haiku-5-5'),
    @('anthropic', 'claude-opus-5-5'),
    @('openai',    'gpt-5.4-nano'),
    @('openai',    'gpt-5.5'),
    @('gemini',    'gemini-3.5-flash'),
    @('gemini',    'gemini-pro-latest'),
    @('gemini',    'gemma-4-31b-it')
)
foreach ($m in $matrix) {
    Rec "e2_$($m[1])" @('--provider', $m[0], '--model', $m[1], '--prompt-file', 'prompts\sample_prompts.txt',
                        '--repeat', '3', '--interval', '3', '--max-tokens', '4096')
}
Write-Host ""
Write-Host "===== batch done $(Get-Date -Format HH:mm:ss) ====="
