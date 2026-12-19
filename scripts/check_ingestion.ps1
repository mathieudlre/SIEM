# Lot 5 : qualité d'ingestion, de bout en bout sur le lab (stack démarrée).
#  1. chaque événement porte event.original, event.hash (= _id), event.ingested, ecs.version ;
#  2. un même événement envoyé DEUX fois au rejeu donne un seul document et un seul
#     événement analysé (Nats-Msg-Id = event.hash, _id = event.hash) ;
#  3. un événement malformé injecté dans NATS (compte vector) n'est pas analysé :
#     il part dans le stream DLQ, avec sa raison ;
#  4. mesure (information) : part du brut dans la taille des documents.
# Usage : ./scripts/check_ingestion.ps1
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
. (Join-Path $PSScriptRoot 'lib\OpenSearch.ps1')

$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}
function Search($index, $body) {
    $r = Invoke-SiemOpenSearch 'POST' "/$index/_search" ($body | ConvertTo-Json -Depth 10 -Compress)
    Assert-SiemOk $r "recherche $index"; $r.Body
}
# Compteur Prometheus du moteur (somme des séries qui correspondent)
function Get-EngineCounter($pattern) {
    $m = (Invoke-WebRequest -UseBasicParsing http://localhost:9100/metrics).Content -split "`n" | Where-Object { $_ -match $pattern }
    ($m | ForEach-Object { [double](($_ -split ' ')[-1]) } | Measure-Object -Sum).Sum
}
# CLI nats de l'image d'initialisation (certificat client de siem-init, TLS mutuel)
function Invoke-Nats($user, $password, [string[]]$natsArgs, $stdin = $null) {
    $env:SIEM_CHECK_NATS_PW = $password
    try {
        $cmd = { $input | docker compose run --rm --no-deps -T -e NATS_URL=tls://nats:4222 -e NATS_CA=/certs/ca.crt -e NATS_CERT=/certs/admin.crt `
            -e NATS_KEY=/certs/admin.key -e NATS_USER=$user -e NATS_PASSWORD=$env:SIEM_CHECK_NATS_PW --entrypoint nats siem-init --timeout 5s @natsArgs 2>$null }
        if ($null -ne $stdin) { $stdin | & $cmd } else { & $cmd }
    } finally { Remove-Item env:SIEM_CHECK_NATS_PW -ErrorAction SilentlyContinue }
}

# --- 1. Champs du lot 5 --------------------------------------------------------------
Test-Step 'Brut, empreinte, ingestion et version ECS sur chaque source récente' {
    $b = Search 'siem-events-*' @{ size = 0; query = @{ range = @{ 'event.ingested' = @{ gte = 'now-30m' } } }
        aggs = @{ m = @{ terms = @{ field = 'event.module'; size = 20 }; aggs = @{ h = @{ top_hits = @{ size = 1; sort = @(@{ 'event.ingested' = 'desc' }); _source = @('event.original', 'event.hash', 'event.ingested', 'ecs.version') } } } } } }
    $mods = $b.aggregations.m.buckets
    if (-not $mods) { throw 'aucun événement ingéré depuis 30 min avec event.ingested' }
    $res = foreach ($m in $mods) {
        $hit = $m.h.hits.hits[0]; $s = $hit._source
        if (-not $s.event.original) { throw "$($m.key) : event.original absent" }
        if ($s.event.hash -notmatch '^[0-9a-f]{64}$') { throw "$($m.key) : event.hash invalide" }
        if ($hit._id -ne $s.event.hash) { throw "$($m.key) : _id ($($hit._id)) différent de event.hash" }
        if ($s.ecs.version -ne '8.17.0') { throw "$($m.key) : ecs.version $($s.ecs.version)" }
        $m.key
    }
    "modules contrôlés : $($res -join ', ')"
}

# --- 2. Déduplication ------------------------------------------------------------------
Test-Step 'Même événement envoyé deux fois : un seul document, un seul événement analysé' {
    $marker = "check-dedup-$([guid]::NewGuid().ToString('N').Substring(0, 12))"
    $ts = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
    $line = '{"@timestamp":"' + $ts + '","EventID":4625,"Channel":"Security","Hostname":"DEDUP01","TargetUserName":"' + $marker + '","IpAddress":"192.0.2.10","Message":"An account failed to log on."}'
    $before = Get-EngineCounter '^siem_events_received_total\{.*module="windows"'
    $env:REPLAY_PASSWORD = Get-SiemEnvValue 'REPLAY_PASSWORD'
    try {
        foreach ($i in 1, 2) {
            $code = $line | docker compose run --rm --no-deps -T -e REPLAY_PASSWORD --entrypoint sh siem-init -c `
                "curl -s -o /dev/null -w '%{http_code}' --cacert /certs/ca.crt -u replay:`$REPLAY_PASSWORD -H 'Content-Type: application/x-ndjson' --data-binary @- https://vector:8080/windows" 2>$null
            if ($code -ne '200') { throw "envoi $i : HTTP $code" }
        }
    } finally { Remove-Item env:REPLAY_PASSWORD -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 12
    $docs = (Search 'siem-events-windows-*' @{ size = 5; query = @{ term = @{ 'user.name' = $marker } } }).hits.hits
    $after = Get-EngineCounter '^siem_events_received_total\{.*module="windows"'
    if (@($docs).Count -ne 1) { throw "$(@($docs).Count) document(s) pour $marker" }
    if (($after - $before) -ne 1) { throw "le moteur a reçu $($after - $before) événement(s) Windows (1 attendu)" }
    "2 envois -> 1 document (_id $($docs[0]._id.Substring(0, 12))…) et 1 événement reçu par le moteur"
}

# --- 3. DLQ ------------------------------------------------------------------------------
Test-Step 'Événement malformé injecté dans NATS : rejeté vers la DLQ avec sa raison' {
    $adminPw = Get-SiemEnvValue 'NATS_ADMIN_PASSWORD'
    $countOf = { ((Invoke-Nats 'admin' $adminPw @('stream', 'info', 'DLQ', '--json')) -join '' | ConvertFrom-Json).state.messages }
    $before = & $countOf
    $invalidBefore = Get-EngineCounter '^siem_events_invalid_total\{.*reason="timestamp"'
    # Compte vector (le seul à publier sur events.>) : horodatage illisible
    $bad = '{"@timestamp":"hier soir","event":{"module":"system"},"message":"check-dlq"}'
    Invoke-Nats 'vector' (Get-SiemEnvValue 'NATS_VECTOR_PASSWORD') @('pub', 'events.check', '--jetstream', '--force-stdin') $bad | Out-Null
    Start-Sleep -Seconds 8
    $after = & $countOf
    $invalidAfter = Get-EngineCounter '^siem_events_invalid_total\{.*reason="timestamp"'
    if ($after -ne $before + 1) { throw "DLQ : $before -> $after message(s)" }
    if ($invalidAfter -ne $invalidBefore + 1) { throw "siem_events_invalid_total{reason=timestamp} : $invalidBefore -> $invalidAfter" }
    $last = (Invoke-Nats 'admin' $adminPw @('stream', 'get', 'DLQ', '--last-for', 'dlq.events', '--json')) -join '' | ConvertFrom-Json
    $hdr = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($last.hdrs))
    if ($hdr -notmatch 'Siem-Dlq-Reason: timestamp') { throw "en-têtes de la DLQ : $hdr" }
    "DLQ : $before -> $after message(s), raison « timestamp », compteur +1"
}

# --- 4. Mesure (information) ----------------------------------------------------------------
$sample = (Search 'siem-events-*' @{ size = 300; sort = @(@{ 'event.ingested' = 'desc' }); query = @{ exists = @{ field = 'event.original' } } }).hits.hits
if ($sample) {
    $docBytes = ($sample | ForEach-Object { [Text.Encoding]::UTF8.GetByteCount(($_._source | ConvertTo-Json -Depth 20 -Compress)) } | Measure-Object -Average).Average
    $rawBytes = ($sample | ForEach-Object { [Text.Encoding]::UTF8.GetByteCount([string]$_._source.event.original) } | Measure-Object -Average).Average
    Write-Host ("[INFO] {0} documents récents : {1:N0} octets en moyenne, dont {2:N0} pour event.original ({3:P0})" -f @($sample).Count, $docBytes, $rawBytes, ($rawBytes / $docBytes))
}

Write-Host ''
if ($fail -eq 0) { Write-Host 'Ingestion (lot 5) : tout est OK' -ForegroundColor Green; exit 0 }
Write-Host "$fail vérification(s) en échec" -ForegroundColor Red; exit 1
