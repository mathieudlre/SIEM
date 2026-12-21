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

# --- PostgreSQL (lot 6b) : pg_dump -> restauration dans une base de TEST -> comparaison
$pgDb = 'siem_check_restore'
function Invoke-PgSql($db, $sql) { (docker compose exec -T postgres psql -U postgres -d $db -At -c $sql 2>&1) -join ' ' }
Test-Step 'Service pg-backup actif (sauvegarde quotidienne)' {
    $state = docker inspect -f '{{.State.Status}}' siem-pg-backup 2>$null
    if ($state -ne 'running') { throw "siem-pg-backup : $state" }
    # le contenu fait foi, pas les logs : un pg_dump en échec a déjà été annoncé
    # comme une réussite (fichier de 0 octet), avant le correctif de pg-backup.sh
    # sans guillemets doubles dans sh -c : PowerShell 5.1 les transmet mal
    $files = @(docker compose exec -T pg-backup sh -c 'cd /backups && wc -c siem-*.dump' 2>$null |
        ForEach-Object { "$_".Trim() } | Where-Object { $_ -match '^\d+ siem-.*\.dump$' })
    if (-not $files) { throw 'aucune sauvegarde dans le volume pg-backups' }
    $empty = @($files | Where-Object { $_ -match '^0 ' } | ForEach-Object { ($_ -split ' ', 2)[1] })
    if ($empty) {
        throw "sauvegarde(s) vide(s) : $($empty -join ', ') (à supprimer : docker compose exec pg-backup rm /backups/<nom>)"
    }
    $last = ($files | Sort-Object { ($_ -split ' ', 2)[1] } | Select-Object -Last 1) -split ' ', 2
    docker compose exec -T pg-backup pg_restore --list "/backups/$($last[1])" 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "dernière sauvegarde illisible : $($last[1])" }
    "$($files.Count) sauvegarde(s) ; dernière : $($last[1]) ($($last[0]) octets, relue par pg_restore)"
}
Test-Step 'pg_dump en échec : signalé, sans fichier ni suppression' {
    $count = { (docker compose exec -T pg-backup sh -c 'ls /backups | grep -c "^siem-.*\.dump$"' 2>$null | Select-Object -Last 1) }
    $before = & $count
    # serveur injoignable : rien n écoute sur 127.0.0.1 dans le conteneur (échec immédiat)
    $out = docker compose exec -T -e PG_HOST=127.0.0.1 pg-backup /bin/sh /pg-backup.sh once 2>&1 | Out-String
    $onceCode = $LASTEXITCODE
    if ($onceCode -eq 0) { throw "mode once : code 0 malgré l'échec ($out)" }
    # mode boucle, coupé après la première tentative
    $loop = docker compose exec -T -e PG_HOST=127.0.0.1 -e PG_BACKUP_INTERVAL_SECS=2 pg-backup timeout 5 /bin/sh /pg-backup.sh 2>&1 | Out-String
    if ($loop -notmatch 'ÉCHEC de la sauvegarde' -or $loop -match 'sauvegarde /backups') { throw "mode boucle : $loop" }
    $after = & $count
    if ($after -ne $before) { throw "fichiers : $before avant, $after après" }
    "once : code $onceCode ; boucle : « ÉCHEC » journalisé ; $after fichier(s), aucun ajouté ni supprimé"
}
$pgCountSql = "SELECT (SELECT count(*) FROM alert_state) || '/' || (SELECT count(*) FROM audit_log) || '/' || coalesce((SELECT hash FROM audit_log ORDER BY seq DESC LIMIT 1), '-')"
$pgBefore = Invoke-PgSql 'siem' $pgCountSql
$pgDump = $null
Test-Step 'Sauvegarde PostgreSQL de test (pg_dump)' {
    $script:pgDump = & (Join-Path $PSScriptRoot 'backup_postgres.ps1') | Select-Object -Last 1
    if ($script:pgDump -notmatch '^siem-\d{8}T\d{6}Z\.dump$') { throw "nom inattendu : $script:pgDump" }
    $script:pgDump
}
Test-Step 'Restauration dans une autre base : mêmes alertes, même tête de chaîne d''audit' {
    if (-not $pgDump) { throw 'pas de sauvegarde à restaurer' }
    & (Join-Path $PSScriptRoot 'restore_postgres.ps1') -Dump $pgDump -Database $pgDb | Out-Null
    $after = Invoke-PgSql $pgDb $pgCountSql
    $b = $pgBefore -split '/'; $a = $after -split '/'
    # des alertes ou des faits d'audit ont pu arriver entre le comptage et la sauvegarde
    if ([int]$a[0] -lt [int]$b[0] -or [int]$a[1] -lt [int]$b[1]) { throw "avant : $pgBefore ; restauré : $after" }
    # même nombre d'enregistrements : la tête de chaîne doit être identique
    if ($a[1] -eq $b[1] -and $a[2] -ne $b[2]) { throw "tête de chaîne différente : $($b[2]) / $($a[2])" }
    $trigger = Invoke-PgSql $pgDb "SELECT count(*) FROM pg_trigger WHERE tgname LIKE 'audit_log_%'"
    if ([int]$trigger -lt 2) { throw "déclencheurs d'ajout seul absents de la copie ($trigger)" }
    "$($a[0]) alerte(s), $($a[1]) enregistrement(s) d'audit, tête $($a[2].Substring(0, [Math]::Min(12, $a[2].Length))) ; déclencheurs d'ajout seul restaurés"
}
Test-Step 'Nettoyage PostgreSQL (base et sauvegarde de test uniquement)' {
    docker compose exec -T postgres dropdb -U postgres --if-exists $pgDb 2>&1 | Out-Null
    if ($pgDump) { docker compose exec -T pg-backup rm -f "/backups/$pgDump" 2>&1 | Out-Null }
    "base $pgDb et $pgDump supprimées"
}

if ($fail) { Write-Host "`n$fail vérification(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host "`nSauvegardes : tout est OK" -ForegroundColor Green
