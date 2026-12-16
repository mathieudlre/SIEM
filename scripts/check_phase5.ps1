# Phase 5 : notifications (regroupement, routage, email) et dashboards.
#  - rafale d'alertes : rejeu CloudTrail (2 alertes même règle, même IP) PUIS
#    rejoué une 2e fois -> UNE notification, les autres occurrences regroupées ;
#  - alertes de niveau bas (échec SSH isolé) -> jamais notifiées ;
#  - emails de niveau high reçus par le SMTP du lab (Mailpit) ;
#  - 4 dashboards importés, documents de santé écrits.
# Usage : ./scripts/check_phase5.ps1   (stack démarrée)
$ErrorActionPreference = 'Continue'   # voir check_phase1.ps1 (stderr natif sous PS 5.1)
Set-Location (Join-Path $PSScriptRoot '..')

function Get-EnvValue($name) { ((Get-Content .env | Where-Object { $_ -match "^$name=" }) -replace "^$name=", '').Trim() }
$osPw = Get-EnvValue 'OPENSEARCH_ADMIN_PASSWORD'
$startTs = (Get-Date).ToUniversalTime()
$start = $startTs.AddSeconds(-5).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
function Get-NotifyMetric($outcome) {
    $m = (Invoke-WebRequest -UseBasicParsing http://localhost:9101/metrics).Content
    $v = [regex]::Match($m, "(?m)^siem_notify_alerts_total\{outcome=`"$outcome`"\} (\d+)").Groups[1].Value
    if ($v) { [int]$v } else { 0 }
}
$before = @{}; foreach ($o in 'grouped', 'below_threshold', 'new_group') { $before[$o] = Get-NotifyMetric $o }
# L'API de Mailpit répond en JSON sans charset : Windows PowerShell 5.1 décoderait
# alors en ISO-8859-1 (accents cassés). On décode explicitement en UTF-8.
function Get-Mailpit($path) { [Text.Encoding]::UTF8.GetString((Invoke-WebRequest -UseBasicParsing "http://localhost:8025/api/v1/$path").RawContentStream.ToArray()) | ConvertFrom-Json }
$mailBefore = (Get-Mailpit 'messages?limit=1').total

# --- 1. Rafales d'alertes ------------------------------------------------------
Push-Location engine; & cargo build -q --release -p siemctl 2>&1 | Out-Null; $siemctl = (Resolve-Path 'target\release\siemctl.exe').Path; Pop-Location
& (Join-Path $PSScriptRoot 'export_ca.ps1') | Out-Null   # CA du lab pour le rejeu HTTPS (lot 3)
Write-Host '> rejeu CloudTrail (StopLogging + DeleteTrail depuis 203.0.113.77), deux fois de suite'
& $siemctl replay --source cloudtrail tests\samples\cloudtrail\disable_logging.json | Out-Null
Start-Sleep -Seconds 3
& $siemctl replay --source cloudtrail tests\samples\cloudtrail\disable_logging.json | Out-Null
Write-Host '> échec SSH isolé (alerte de niveau low)'
docker compose exec -T -e SSHPASS=faux attacker sh -c 'sshpass -e ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o PubkeyAuthentication=no alice@victim-linux true' 2>$null
Write-Host '> attente : group_wait (15 s) + traitement...'
Start-Sleep -Seconds 35

# --- 2. Vérifications --------------------------------------------------------------
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}
$since = [int]([DateTimeOffset]::UtcNow - [DateTimeOffset]$startTs).TotalSeconds + 10
$notifs = docker compose logs --no-log-prefix --since "${since}s" siem-notify 2>$null | Where-Object { $_ -match '"message":"notification"' } | ForEach-Object { ($_ | ConvertFrom-Json).fields }
# Relance dans les 10 min (group_interval) : le groupe CloudTrail a DÉJÀ été notifié, les
# nouvelles occurrences doivent être comptées en silence (c'est l'anti-fatigue voulu).
$earlier = docker compose logs --no-log-prefix --since "$($since + 660)s" --until "${since}s" siem-notify 2>$null | Where-Object { $_ -match '"message":"notification"' -and $_ -match 'CloudTrail' }
$rerun = [bool]$earlier

Test-Step 'Regroupement : 4 alertes CloudTrail -> 1 notification' {
    $ct = @($notifs | Where-Object { $_.rule -like '*CloudTrail*' })
    $g = (Get-NotifyMetric 'grouped') - $before['grouped']
    if ($rerun) {
        if ($ct.Count -ne 0) { throw "relance : $($ct.Count) nouvelle(s) notification(s), 0 attendue pendant group_interval" }
        if ($g -lt 4) { throw "relance : seulement $g alerte(s) rattachée(s) au groupe existant" }
        return "relance dans les 10 min : 0 nouvelle notification, $g occurrence(s) comptée(s) en silence dans le groupe déjà notifié"
    }
    if ($ct.Count -ne 1) { throw "$($ct.Count) notification(s) CloudTrail" }
    if ($g -lt 3) { throw "seulement $g alerte(s) regroupée(s)" }
    "1 notification « $($ct[0].rule) » ($($ct[0].entity)) pour $($ct[0].count) occurrence(s) ; $g alerte(s) rattachée(s) à un groupe existant, toutes règles confondues"
}
Test-Step 'Routage : les alertes de niveau low ne sont pas notifiées' {
    $low = (Get-NotifyMetric 'below_threshold') - $before['below_threshold']
    if ($low -lt 1) { throw 'aucune alerte low reçue par le notificateur' }
    if ($notifs | Where-Object { $_.level -eq 'low' }) { throw 'une alerte low a été notifiée' }
    "$low alerte(s) low reçue(s), 0 notifiée"
}
Test-Step 'Email : alertes high reçues par Mailpit (SMTP du lab)' {
    $msgs = (Get-Mailpit 'messages?limit=20').messages | Where-Object { $_.Subject -like '*CloudTrail*' }
    $new = (Get-Mailpit 'messages?limit=1').total - $mailBefore
    if (-not $msgs) { throw 'aucun email CloudTrail dans Mailpit' }
    if ($new -lt 1 -and -not $rerun) { throw "$new nouvel email" }
    $body = (Get-Mailpit "message/$($msgs[0].ID)").Text
    if ($body -notmatch 'Risque : \d+') { throw 'corps sans score de risque' }
    "$new nouvel(s) email(s) ; sujet : « $($msgs[0].Subject) »"
}
Test-Step 'Dashboards importés (4)' {
    $auth = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("admin:$osPw"))
    $r = Invoke-RestMethod 'http://localhost:5601/api/saved_objects/_find?type=dashboard&per_page=50' -Headers @{ Authorization = $auth }
    $ids = $r.saved_objects.id | Where-Object { $_ -like 'siem-*' }
    foreach ($id in 'siem-overview', 'siem-attack-map', 'siem-risk', 'siem-health') { if ($ids -notcontains $id) { throw "manquant : $id" } }
    ($r.saved_objects | Where-Object { $_.id -like 'siem-*' } | ForEach-Object { $_.attributes.title }) -join ' | '
}
Test-Step 'Dashboards : chaque champ utilisé existe et est agrégeable' {
    # Une visualisation qui « ne s'affiche pas » vient presque toujours d'un champ
    # absent ou non agrégeable (texte, type différent selon l'index).
    $patterns = @{ 'siem-events' = 'siem-events-*'; 'siem-alerts' = 'siem-alerts-*'; 'siem-health' = 'siem-health-*' }
    $problems = @(); $checked = 0
    foreach ($line in Get-Content dashboards\saved-objects\siem-dashboards.ndjson -Encoding UTF8) {
        $o = $line | ConvertFrom-Json
        if ($o.type -ne 'visualization' -or -not $o.references) { continue }
        $vis = $o.attributes.visState | ConvertFrom-Json
        $index = $patterns[$o.references[0].id]
        foreach ($f in ($vis.aggs | ForEach-Object { $_.params.field } | Where-Object { $_ })) {
            $caps = docker compose exec -T opensearch curl -sk -u "admin:$osPw" "https://localhost:9200/$index/_field_caps?fields=$f" | ConvertFrom-Json
            $types = $caps.fields.$f.PSObject.Properties
            $checked++
            if (-not $types) { $problems += "$($o.attributes.title) : champ $f absent de $index"; continue }
            foreach ($t in $types) { if (-not $t.Value.aggregatable) { $problems += "$($o.attributes.title) : $f ($($t.Name)) non agrégeable" } }
            if (@($types).Count -gt 1) { $problems += "$($o.attributes.title) : $f a plusieurs types ($(($types.Name) -join ', '))" }
        }
    }
    if ($problems) { throw ($problems -join ' ; ') }
    "$checked champs vérifiés"
}
Test-Step 'Carte ATT&CK : la requête de la visualisation Vega répond' {
    $q = '{"size":0,"aggs":{"tactic":{"terms":{"field":"threat.tactic.name","size":20},"aggs":{"technique":{"terms":{"field":"threat.technique.id","size":40}}}}}}'
    $r = $q | docker compose exec -T opensearch curl -sk -u "admin:$osPw" -H 'Content-Type: application/json' 'https://localhost:9200/siem-alerts-*/_search' --data-binary '@-' | ConvertFrom-Json
    $b = $r.aggregations.tactic.buckets
    if (-not $b) { throw 'aucune tactique agrégée' }
    ($b | ForEach-Object { "$($_.key) ($(@($_.technique.buckets).Count) techn.)" }) -join ', '
}
Test-Step 'Santé de la pipeline : documents siem-health récents' {
    $q = @{ size = 1; sort = @(@{ '@timestamp' = 'desc' }); query = @{ range = @{ '@timestamp' = @{ gte = 'now-2m' } } } } | ConvertTo-Json -Depth 10 -Compress
    $r = $q | docker compose exec -T opensearch curl -sk -u "admin:$osPw" -H 'Content-Type: application/json' 'https://localhost:9200/siem-health-*/_search' --data-binary '@-' | ConvertFrom-Json
    if ($r.hits.total.value -lt 1) { throw 'aucun document depuis 2 min' }
    $h = $r.hits.hits[0]._source.siem.health
    "$($h.events_per_s) évén./s, $($h.consumer_pending) message(s) en attente, $($h.correlation_groups) groupe(s), $($h.rules) règles"
}
Test-Step 'Discord' {
    if (-not (Get-EnvValue 'DISCORD_WEBHOOK_URL')) { return 'webhook non configuré : notifications dans le journal (format testé par cargo test -p siem-notify)' }
    $m = (Invoke-WebRequest -UseBasicParsing http://localhost:9101/metrics).Content
    if ($m -notmatch 'siem_notify_sent_total\{channel="discord"\} [1-9]') { throw 'aucun envoi Discord réussi' }
    'messages envoyés au webhook'
}

if ($fail) { Write-Host "`n$fail vérification(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host "`nPhase 5 : tout est OK" -ForegroundColor Green
