# Restauration d'un snapshot du dépôt « siem-backups ».
#
# PAR DÉFAUT, RIEN N'EST ÉCRASÉ : les index sont restaurés sous un autre nom
# (préfixe « restored- »), à côté des index en service, pour consulter ou comparer.
#
# Usage :
#   ./scripts/restore.ps1 -Snapshot <nom>                         index siem-* -> restored-siem-*
#   ./scripts/restore.ps1 -Snapshot <nom> -Indices 'siem-alerts-*'
#   ./scripts/restore.ps1 -Snapshot <nom> -Prefix 'audit-'
#   ./scripts/restore.ps1 -Snapshot <nom> -Indices 'siem-alerts-2026.12.14' -Replace
#       REMPLACE les index existants par leur version sauvegardée : ils sont fermés
#       puis restaurés. Les documents écrits après le snapshot sont PERDUS.
#
# Liste des snapshots : ./scripts/backup.ps1 -List
param(
    [Parameter(Mandatory)] [string]$Snapshot,
    [string]$Indices = 'siem-*',
    [string]$Prefix = 'restored-',
    [switch]$Replace
)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
. "$PSScriptRoot\lib\OpenSearch.ps1"
$repo = 'siem-backups'

if ($Snapshot -cnotmatch '^[a-z0-9][a-z0-9._-]{0,99}$') { throw "nom de snapshot invalide : $Snapshot" }
if ($Indices -notmatch '^[a-z0-9*][a-z0-9.*_,-]*$') { throw "motif d'index invalide : $Indices" }
if ($Prefix -cnotmatch '^[a-z0-9][a-z0-9._-]*$') { throw "préfixe invalide : $Prefix" }

$info = Invoke-SiemOpenSearch GET "/_snapshot/$repo/$Snapshot"
Assert-SiemOk $info "snapshot $Snapshot"
if ($info.Body.snapshots[0].state -ne 'SUCCESS') { throw "snapshot $Snapshot : état $($info.Body.snapshots[0].state)" }

if ($Replace) {
    Write-Host "!  -Replace : les index '$Indices' existants vont être FERMÉS puis remplacés par le snapshot $Snapshot." -ForegroundColor Yellow
    $close = Invoke-SiemOpenSearch POST "/$Indices/_close?ignore_unavailable=true&allow_no_indices=true"
    Assert-SiemOk $close "fermeture de $Indices"
    $body = (@{ indices = $Indices; include_global_state = $false; ignore_unavailable = $true } | ConvertTo-Json -Compress)
} else {
    $body = (@{ indices = $Indices; include_global_state = $false; ignore_unavailable = $true
                rename_pattern = '(.+)'; rename_replacement = "$Prefix`$1" } | ConvertTo-Json -Compress)
}

Write-Host "> restauration de $Indices depuis $Snapshot..."
$r = Invoke-SiemOpenSearch POST "/_snapshot/$repo/$Snapshot/_restore?wait_for_completion=true" $body
Assert-SiemOk $r "restauration de $Snapshot"
$s = $r.Body.snapshot
if ($s.shards.failed -gt 0) { throw "restauration : $($s.shards.failed) shard(s) en échec" }
Write-Host "Restauré : $(@($s.indices).Count) index, $($s.shards.successful) shard(s)" -ForegroundColor Green
if (-not $Replace) {
    Write-Host "Index restaurés sous le préfixe '$Prefix' (hors des motifs siem-* : ni dashboards, ni rétention ISM)."
    Write-Host "Pour les supprimer après consultation : DELETE /$Prefix* (Dashboards > Dev Tools)"
}
