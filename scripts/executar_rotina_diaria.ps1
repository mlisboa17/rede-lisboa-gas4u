<#
.SYNOPSIS
    Executa a rotina diaria do Sistema de Inteligencia e Auditoria (GAS4YOU - Rede Lisboa).
    Sincroniza os ultimos dias, roda os motores de Auditoria e Comercial e gera o
    Resumo Executivo Matinal em data\briefings\ (Markdown, JSON e texto WhatsApp).

.EXAMPLE
    .\scripts\executar_rotina_diaria.ps1
    .\scripts\executar_rotina_diaria.ps1 -SyncDays 3 -SkipSync
#>

param(
    [int]$SyncDays = 2,
    [int]$LookbackDays = 30,
    [int]$AiTriageLimit = 15,
    [switch]$SkipSync,
    [switch]$SkipAi
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
Set-Location $ProjectRoot

# Carrega variaveis do arquivo .env (se existir)
$EnvFile = Join-Path $ProjectRoot ".env"
if (Test-Path $EnvFile) {
    Get-Content $EnvFile | ForEach-Object {
        $line = $_.Trim()
        if ($line -and -not $line.StartsWith("#") -and $line.Contains("=")) {
            $parts = $line.Split("=", 2)
            $key = $parts[0].Trim()
            $val = $parts[1].Trim().Trim('"').Trim("'")
            if ($key -and $val -and -not [Environment]::GetEnvironmentVariable($key, "Process")) {
                [Environment]::SetEnvironmentVariable($key, $val, "Process")
            }
        }
    }
}

if (-not $env:GASFORYOU_APP_ID) {
    $env:GASFORYOU_APP_ID = "46"
}

$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $PythonExe)) {
    throw "Ambiente virtual .venv nao encontrado em $PythonExe"
}

$LogsDir = Join-Path $ProjectRoot "data\logs"
New-Item -ItemType Directory -Force -Path $LogsDir | Out-Null
$TodayTag = Get-Date -Format "yyyy-MM-dd"
$LogFile = Join-Path $LogsDir "daily_$TodayTag.log"

$ArgsList = @("-m", "intelligence.run_daily", "--sync-days", "$SyncDays", "--lookback-days", "$LookbackDays", "--print-whatsapp")
if ($SkipSync) {
    $ArgsList += "--skip-sync"
}
if (-not $SkipAi -and ($env:GEMINI_API_KEY -or $env:GOOGLE_API_KEY)) {
    if ($AiTriageLimit -gt 0) {
        $ArgsList += @("--ai-triage-limit", "$AiTriageLimit")
    }
    $ArgsList += "--ai-briefing"
}

$StartStamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
"[$StartStamp] Iniciando rotina diaria (SyncDays=$SyncDays, LookbackDays=$LookbackDays, SkipSync=$SkipSync)" | Out-File -FilePath $LogFile -Append -Encoding utf8

& $PythonExe @ArgsList 2>&1 | Tee-Object -FilePath $LogFile -Append
$ExitCode = $LASTEXITCODE

$EndStamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
"[$EndStamp] Finalizado com codigo $ExitCode" | Out-File -FilePath $LogFile -Append -Encoding utf8
exit $ExitCode
