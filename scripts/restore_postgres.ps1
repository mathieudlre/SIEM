# Restauration d'une sauvegarde PostgreSQL (lot 6b), lue dans le volume pg-backups.
#
# PAR DÉFAUT, RIEN N'EST ÉCRASÉ : la sauvegarde est restaurée dans une AUTRE base
# (siem_restored par défaut), à côté de la base en service, pour consulter ou comparer.
#
# Usage :
#   ./scripts/restore_postgres.ps1 -Dump siem-20261220T030000Z.dump
#   ./scripts/restore_postgres.ps1 -Dump <fichier> -Database siem_avant_incident
#   ./scripts/restore_postgres.ps1 -Dump <fichier> -Replace
#       REMPLACE la base en service : siem-api et siem-soar sont arrêtés, la base siem
#       est vidée puis restaurée, et les services redémarrés. Les changements faits
#       après la sauvegarde (triage, journal d'audit) sont PERDUS.
#
# Liste des sauvegardes : ./scripts/backup_postgres.ps1 -List
param(
    [Parameter(Mandatory)] [string]$Dump,
    [string]$Database = 'siem_restored',
    [switch]$Replace
)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

if ($Dump -cnotmatch '^siem-\d{8}T\d{6}Z\.dump$') { throw "nom de sauvegarde invalide : $Dump" }
if ($Database -cnotmatch '^[a-z][a-z0-9_]{0,62}$' -or $Database -eq 'postgres') { throw "nom de base invalide : $Database" }
function Invoke-Pg([string[]]$cmd) {
    # stderr (NOTICE...) ne doit pas interrompre : seul le code de sortie compte (PS 5.1)
    $ErrorActionPreference = 'Continue'
    $out = docker compose exec -T postgres @cmd 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0) { throw "$($cmd -join ' ') : $($out -join ' ')" }
    $out
}
Invoke-Pg @('test', '-s', "/backups/$Dump") | Out-Null

if ($Replace) {
    Write-Host "!  -Replace : la base siem va être REMPLACÉE par $Dump." -ForegroundColor Yellow
    docker compose stop siem-soar siem-api pg-backup 2>&1 | Out-Null
    try {
        # --clean : supprime puis recrée chaque objet ; le propriétaire reste siem_migrate
        Invoke-Pg @('pg_restore', '-U', 'postgres', '-d', 'siem', '--clean', '--if-exists', '--exit-on-error', "/backups/$Dump") | Out-Null
    } finally {
        docker compose up -d siem-api siem-soar pg-backup 2>&1 | Out-Null
    }
    Write-Host "Base siem restaurée depuis $Dump ; services redémarrés" -ForegroundColor Green
    exit 0
}

Invoke-Pg @('dropdb', '-U', 'postgres', '--if-exists', $Database) | Out-Null
Invoke-Pg @('createdb', '-U', 'postgres', '-O', 'siem_migrate', $Database) | Out-Null
Invoke-Pg @('pg_restore', '-U', 'postgres', '-d', $Database, '--exit-on-error', "/backups/$Dump") | Out-Null
$counts = Invoke-Pg @('psql', '-U', 'postgres', '-d', $Database, '-At', '-c', 'SELECT (SELECT count(*) FROM alert_state) || '' alertes, '' || (SELECT count(*) FROM audit_log) || '' enregistrements d''''audit''')
Write-Host "Restauré dans la base $Database : $counts" -ForegroundColor Green
Write-Host "Consultation : docker compose exec postgres psql -U postgres -d $Database ; suppression : dropdb -U postgres $Database"
