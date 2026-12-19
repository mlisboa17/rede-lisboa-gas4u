<#
.SYNOPSIS
    Registra (ou remove) a tarefa diaria automatica no Agendador de Tarefas do Windows
    para executar a rotina GAS4YOU + Resumo Executivo Matinal todos os dias no horario definido.

.EXAMPLE
    # Agendar todos os dias as 07:00:
    .\scripts\agendar_rotina_diaria.ps1 -Horario "07:00"

    # Remover agendamento:
    .\scripts\agendar_rotina_diaria.ps1 -Remover
#>

param(
    [string]$Horario = "07:00",
    [string]$NomeTarefa = "RedeLisboa_Gas4You_RotinaDiaria",
    [int]$SyncDays = 2,
    [switch]$Remover
)

$ErrorActionPreference = "Stop"
$ProjectRoot = Split-Path -Parent $PSScriptRoot
$RunnerScript = Join-Path $ProjectRoot "scripts\executar_rotina_diaria.ps1"

if ($Remover) {
    $existing = Get-ScheduledTask -TaskName $NomeTarefa -ErrorAction SilentlyContinue
    if ($existing) {
        Unregister-ScheduledTask -TaskName $NomeTarefa -Confirm:$false
        Write-Host "Tarefa '$NomeTarefa' removida do Agendador de Tarefas do Windows." -ForegroundColor Yellow
    } else {
        Write-Host "Tarefa '$NomeTarefa' nao estava registrada." -ForegroundColor Gray
    }
    exit 0
}

if (-not (Test-Path $RunnerScript)) {
    throw "Script executor nao encontrado: $RunnerScript"
}

$ActionArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$RunnerScript`" -SyncDays $SyncDays"
$Action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $ActionArgs -WorkingDirectory $ProjectRoot
$Trigger = New-ScheduledTaskTrigger -Daily -At $Horario
$Settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries

Register-ScheduledTask `
    -TaskName $NomeTarefa `
    -Action $Action `
    -Trigger $Trigger `
    -Settings $Settings `
    -Description "Rotina diaria GAS4YOU Rede Lisboa: sincronizacao, auditoria, comercial e resumo executivo matinal." `
    -Force | Out-Null

Write-Host "Tarefa '$NomeTarefa' agendada com sucesso para rodar diariamente as $Horario." -ForegroundColor Green
Write-Host "Logs em: $ProjectRoot\data\logs\" -ForegroundColor Cyan
Write-Host "Briefings em: $ProjectRoot\data\briefings\latest_briefing.md" -ForegroundColor Cyan
