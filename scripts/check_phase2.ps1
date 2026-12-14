# Phase 2 : le moteur Rust consomme le bus et produit les alertes des 3 règles Sigma.
#  - lance de vraies actions dans le lab (échecs SSH) et rejoue auditd ;
#  - vérifie dans OpenSearch qu'une alerte existe pour CHAQUE règle ;
#  - vérifie qu'une connexion SSH réussie ne produit PAS d'alerte ;
#  - vérifie les métriques Prometheus du moteur et l'absence de doublons.
# Usage : ./scripts/check_phase2.ps1   (stack démarrée)
$ErrorActionPreference = 'Continue'   # voir check_phase1.ps1 (stderr natif sous PS 5.1)
Set-Location (Join-Path $PSScriptRoot '..')

function Get-EnvValue($name) {
    ((Get-Content .env | Where-Object { $_ -match "^$name=" }) -replace "^$name=", '').Trim()
}
$osPw  = Get-EnvValue 'OPENSEARCH_ADMIN_PASSWORD'
$labPw = Get-EnvValue 'LAB_VICTIM_PASSWORD'
$start = (Get-Date).ToUniversalTime().AddSeconds(-5).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

function Invoke-OsSearch($index, $body) {
    $body | docker compose exec -T opensearch curl -sk -u "admin:$osPw" -H 'Content-Type: application/json' `
        "https://localhost:9200/$index/_search" --data-binary '@-' | ConvertFrom-Json
}

$rules = [ordered]@{
    '619aa7d2-1ed9-4e1a-be2a-b921f0b260cc' = 'Échec SSH'
    '5c9385ea-b88d-4260-afdd-2afdec343b00' = 'curl | sh'
    '9060082f-6da6-4a74-bc7e-3bb0159414c7' = 'Lecture de /etc/shadow'
}

# --- 1. Activité dans le lab --------------------------------------------------
$ssh = 'sshpass -e ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o PubkeyAuthentication=no -o PreferredAuthentications=password'
Write-Host '> 2 échecs SSH (alice, mauvais mot de passe)'
1..2 | ForEach-Object { docker compose exec -T -e SSHPASS=mauvais-mdp attacker sh -c "$ssh alice@victim-linux true" 2>$null | Out-Null }
Write-Host '> 1 connexion SSH réussie (ne doit PAS alerter)'
docker compose exec -T -e SSHPASS=$labPw attacker sh -c "$ssh alice@victim-linux true" 2>$null | Out-Null
Write-Host '> rejeu auditd (curl | sh, cat /etc/shadow...)'
docker compose exec -T victim-linux replay-auditd
Write-Host '> attente du traitement...'
Start-Sleep -Seconds 15

# --- 2. Vérifications ---------------------------------------------------------
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}

$agg = Invoke-OsSearch 'siem-alerts-*' (@{
    size  = 0
    query = @{ range = @{ '@timestamp' = @{ gte = $start } } }
    aggs  = @{ rules = @{ terms = @{ field = 'rule.id'; size = 50 } } }
} | ConvertTo-Json -Depth 10 -Compress)
$counts = @{}
$agg.aggregations.rules.buckets | ForEach-Object { $counts[$_.key] = $_.doc_count }

foreach ($id in $rules.Keys) {
    Test-Step "Alerte '$($rules[$id])'" {
        $n = [int]$counts[$id]
        if ($n -lt 1) { throw 'aucune alerte' }
        "$n alerte(s)"
    }
}
Test-Step 'Échecs SSH : une alerte par échec (2 attendues au moins)' {
    $n = [int]$counts['619aa7d2-1ed9-4e1a-be2a-b921f0b260cc']
    if ($n -lt 2) { throw "$n alerte(s)" }
    "$n"
}

Test-Step 'Connexion réussie : aucune alerte' {
    # siem.source_event est stocké mais pas indexé (pas de requête possible dessus) :
    # on relit les alertes SSH et on vérifie que chacune porte sur un échec.
    $ssh = Invoke-OsSearch 'siem-alerts-*' (@{ size = 50; _source = @('siem.source_event.event.outcome'); query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $start } } },
        @{ term  = @{ 'rule.id' = '619aa7d2-1ed9-4e1a-be2a-b921f0b260cc' } } ) } } } | ConvertTo-Json -Depth 10 -Compress)
    $bad = @($ssh.hits.hits | Where-Object { $_._source.siem.source_event.event.outcome -ne 'failure' })
    if ($bad.Count -gt 0) { throw "$($bad.Count) alerte(s) sur un événement non 'failure'" }
    "toutes les alertes SSH portent sur des échecs"
}

Test-Step 'Contenu d''une alerte (ECS + ATT&CK)' {
    $r = Invoke-OsSearch 'siem-alerts-*' (@{ size = 1; query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $start } } },
        @{ term  = @{ 'rule.id' = '5c9385ea-b88d-4260-afdd-2afdec343b00' } } ) } } } | ConvertTo-Json -Depth 10 -Compress)
    $a = $r.hits.hits[0]._source
    if ($a.event.kind -ne 'alert') { throw "event.kind=$($a.event.kind)" }
    # ECS (depuis la phase 4) : technique parente dans threat.technique.id, sous-technique
    # dans threat.technique.subtechnique.id
    $sub = @($a.threat.technique.subtechnique.id) + @($a.threat.technique.id)
    if ($sub -notcontains 'T1059.004') { throw "techniques=$($a.threat.technique.id -join ','), sous-techniques=$($a.threat.technique.subtechnique.id -join ',')" }
    "kind=$($a.event.kind), sévérité=$($a.event.severity), techniques=$($a.threat.technique.id -join ','), sous-techniques=$($a.threat.technique.subtechnique.id -join ','), commande=« $($a.process.command_line) »"
}

Test-Step 'Pas de doublon (id d''alerte unique)' {
    $r = Invoke-OsSearch 'siem-alerts-*' (@{ size = 0; query = @{ range = @{ '@timestamp' = @{ gte = $start } } }
        aggs = @{ dup = @{ terms = @{ field = 'event.id'; min_doc_count = 2; size = 5 } } } } | ConvertTo-Json -Depth 10 -Compress)
    if ($r.aggregations.dup.buckets.Count -gt 0) { throw "$($r.aggregations.dup.buckets.Count) id(s) en double" }
    'aucun'
}

Test-Step 'Métriques Prometheus du moteur' {
    $m = (Invoke-WebRequest -UseBasicParsing http://localhost:9100/metrics).Content
    foreach ($name in 'siem_events_received_total', 'siem_alerts_total', 'siem_detection_duration_seconds', 'siem_rules_loaded') {
        if ($m -notmatch [regex]::Escape($name)) { throw "métrique absente : $name" }
    }
    # Nombre de règles : celui du dépôt (3 en phase 2, davantage ensuite)
    $rules = [int][regex]::Match($m, '(?m)^siem_rules_loaded (\d+)').Groups[1].Value
    if ($rules -lt 3) { throw "seulement $rules règle(s) chargée(s)" }
    $events = ([regex]::Matches($m, '(?m)^siem_events_received_total\{[^}]*\} (\d+)') | ForEach-Object { [int]$_.Groups[1].Value } | Measure-Object -Sum).Sum
    "$events événements traités, $rules règles chargées"
}

Test-Step 'Prometheus scrape le moteur et Vector' {
    $t = Invoke-RestMethod 'http://localhost:9090/api/v1/targets?state=active'
    $up = $t.data.activeTargets | ForEach-Object { "$($_.labels.job)=$($_.health)" }
    if (($up -match '=up').Count -lt 3) { throw ($up -join ', ') }
    $up -join ', '
}

if ($fail) { Write-Host "`n$fail vérification(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host "`nPhase 2 : tout est OK" -ForegroundColor Green
