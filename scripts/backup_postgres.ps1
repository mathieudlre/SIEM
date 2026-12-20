# Sauvegarde à la demande de PostgreSQL (lot 6b) : pg_dump au format « custom » dans le
# volume pg-backups. La sauvegarde quotidienne automatique est faite par le service
# pg-backup (même script, en boucle ; rétention PG_BACKUP_RETENTION_DAYS jours).
#
# Usage :
#   ./scripts/backup_postgres.ps1          crée une sauvegarde et affiche son nom
#   ./scripts/backup_postgres.ps1 -List    liste les sauvegardes du volume
param([switch]$List)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

if ($List) {
    docker compose exec -T pg-backup sh -c 'ls -l /backups | grep "siem-.*\.dump$" | awk "{print \$5, \$9}"' |
        ForEach-Object { $size, $name = $_ -split ' ', 2; [pscustomobject]@{ Sauvegarde = $name; Octets = [int64]$size } } |
        Format-Table -AutoSize
    exit 0
}

Write-Host '> pg_dump de la base siem...'
$ErrorActionPreference = 'Continue'   # stderr natif sous PS 5.1 : seul le code de sortie compte
$file = docker compose exec -T pg-backup /bin/sh /pg-backup.sh once 2>&1 | ForEach-Object { "$_" } | Select-Object -Last 1
if ($LASTEXITCODE -ne 0 -or "$file" -notmatch '^/backups/siem-\d{8}T\d{6}Z\.dump$') { throw "pg_dump en échec : $file" }
$name = Split-Path $file -Leaf
Write-Host "Sauvegarde PostgreSQL : $name (volume pg-backups)" -ForegroundColor Green
$name
