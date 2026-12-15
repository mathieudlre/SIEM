# Lot 2 : vérification de bout en bout des sauvegardes, SANS toucher aux index en
# service. Snapshot de test -> restauration sous le préfixe « check-restore- » ->
# comparaison du nombre de documents -> suppression des copies et du snapshot de test.
#  1. dépôt « siem-backups » et politique « siem-daily » présents ;
#  2. snapshot complet des index siem-* ;
#  3. restauration des alertes et du journal SOAR sous un autre nom, mêmes comptes ;
#  4. nettoyage (copies et snapshot de TEST uniquement).
# Usage : ./scripts/check_backup.ps1   (stack démarrée)
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
. "$PSScriptRoot\lib\OpenSearch.ps1"
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}
$repo = 'siem-backups'
$snap = 'check-' + (Get-Date).ToUniversalTime().ToString('yyyy.MM.dd-HH.mm.ss')
$prefix = 'check-restore-'
$pattern = 'siem-alerts-*,siem-soar-actions'

Test-Step 'Dépôt de snapshots et politique quotidienne' {
    $r = Invoke-SiemOpenSearch GET "/_snapshot/$repo"; Assert-SiemOk $r 'dépôt'
    if ($r.Body.$repo.type -ne 'fs') { throw "type inattendu : $($r.Body.$repo.type)" }
    $p = Invoke-SiemOpenSearch GET '/_plugins/_sm/policies/siem-daily'; Assert-SiemOk $p 'politique'
    $sm = $p.Body.sm_policy
    "dépôt fs ; siem-daily : « $($sm.creation.schedule.cron.expression) » UTC, index $($sm.snapshot_config.indices), activée : $($sm.enabled)"
}

# Comptes AVANT le snapshot (refresh : les documents récents sont visibles)
$null = Invoke-SiemOpenSearch POST "/$pattern/_refresh"
$before = Invoke-SiemOpenSearch GET "/_cat/indices/${pattern}?format=json&h=index,docs.count"

Test-Step 'Snapshot de test des index siem-*' {
    $r = Invoke-SiemOpenSearch PUT "/_snapshot/$repo/${snap}?wait_for_completion=true" '{"indices": "siem-*", "include_global_state": false, "ignore_unavailable": true}'
    Assert-SiemOk $r 'snapshot'
    if ($r.Body.snapshot.state -ne 'SUCCESS') { throw "état $($r.Body.snapshot.state)" }
    "$snap : SUCCESS, $(@($r.Body.snapshot.indices).Count) index"
}

Test-Step 'Restauration sous un autre nom : mêmes nombres de documents' {
    $body = @{ indices = $pattern; include_global_state = $false; ignore_unavailable = $true
               rename_pattern = '(.+)'; rename_replacement = "$prefix`$1" } | ConvertTo-Json -Compress
    $r = Invoke-SiemOpenSearch POST "/_snapshot/$repo/$snap/_restore?wait_for_completion=true" $body
    Assert-SiemOk $r 'restauration'
    $after = Invoke-SiemOpenSearch GET "/_cat/indices/${prefix}*?format=json&h=index,docs.count"
    Assert-SiemOk $after 'comptes après restauration'
    $restored = @{}; foreach ($i in $after.Body) { $restored[$i.index] = [int]$i.'docs.count' }
    $checked = 0; $docs = 0
    foreach ($i in $before.Body) {
        $copy = "$prefix$($i.index)"
        if (-not $restored.ContainsKey($copy)) { throw "index non restauré : $($i.index)" }
        # Un index du jour peut recevoir des documents entre le comptage et le snapshot
        if ($restored[$copy] -lt [int]$i.'docs.count') { throw "$($i.index) : $($i.'docs.count') avant, $($restored[$copy]) restaurés" }
        $checked++; $docs += $restored[$copy]
    }
    if ($checked -eq 0) { throw 'aucun index d''alertes à comparer' }
    "$checked index comparés, $docs document(s) restaurés"
}

Test-Step 'Nettoyage (copies et snapshot de test uniquement)' {
    $d = Invoke-SiemOpenSearch DELETE "/${prefix}*"; Assert-SiemOk $d 'suppression des copies'
    $s = Invoke-SiemOpenSearch DELETE "/_snapshot/$repo/$snap"; Assert-SiemOk $s 'suppression du snapshot de test'
    "copies $prefix* et snapshot $snap supprimés"
}

if ($fail) { Write-Host "`n$fail vérification(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host "`nSauvegardes : tout est OK" -ForegroundColor Green
