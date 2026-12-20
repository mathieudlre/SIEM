# Sauvegarde à la demande des index du SIEM (siem-*) dans le dépôt « siem-backups »
# (volume Docker « snapshots »). La sauvegarde quotidienne automatique est assurée
# par la politique Snapshot Management « siem-daily » (voir docs/DEPLOYMENT.md).
#
# Usage :
#   ./scripts/backup.ps1                 crée un snapshot « manuel-<date> » et attend la fin
#   ./scripts/backup.ps1 -Name avant-maj crée le snapshot « avant-maj »
#   ./scripts/backup.ps1 -List           liste les snapshots du dépôt
# Crée aussi une sauvegarde PostgreSQL (scripts/backup_postgres.ps1, lot 6b).
param(
    [string]$Name = ('manuel-' + (Get-Date).ToUniversalTime().ToString('yyyy.MM.dd-HH.mm.ss')),
    [switch]$List
)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
. "$PSScriptRoot\lib\OpenSearch.ps1"
$repo = 'siem-backups'

if ($List) {
    $r = Invoke-SiemOpenSearch GET "/_snapshot/$repo/_all"
    Assert-SiemOk $r 'liste des snapshots'
    $r.Body.snapshots | Sort-Object start_time_in_millis | ForEach-Object {
        [pscustomobject]@{
            Snapshot = $_.snapshot
            Etat     = $_.state
            Debut    = ([DateTimeOffset]::FromUnixTimeMilliseconds($_.start_time_in_millis)).UtcDateTime.ToString('yyyy-MM-dd HH:mm') + ' UTC'
            Index    = @($_.indices).Count
            Echecs   = $_.shards.failed
        }
    } | Format-Table -AutoSize
    exit 0
}

# Noms de snapshot : minuscules, sans espace ni caractère spécial d'URL
if ($Name -cnotmatch '^[a-z0-9][a-z0-9._-]{0,99}$') { throw "nom invalide : $Name (minuscules, chiffres, . _ - seulement)" }
$body = '{"indices": "siem-*", "include_global_state": false, "ignore_unavailable": true}'
Write-Host "> snapshot $Name (index siem-*) dans le dépôt $repo..."
$r = Invoke-SiemOpenSearch PUT "/_snapshot/$repo/${Name}?wait_for_completion=true" $body
Assert-SiemOk $r "snapshot $Name"
$s = $r.Body.snapshot
if ($s.state -ne 'SUCCESS' -or $s.shards.failed -gt 0) { throw "snapshot $Name : état $($s.state), $($s.shards.failed) shard(s) en échec" }
Write-Host "Snapshot $Name : SUCCESS, $(@($s.indices).Count) index, $($s.shards.successful) shard(s)" -ForegroundColor Green

# Lot 6b : la base PostgreSQL (triage, journal d'audit) est sauvegardée en même temps
& (Join-Path $PSScriptRoot 'backup_postgres.ps1') | Out-Null
