# Phase 3 : toutes les sources arrivent normalisées, et chaque nouvelle règle alerte.
#  - rejeu : échantillons Windows / CloudTrail / M365 + dataset réel OTRF (LSASS) ;
#  - trafic réel depuis l'attaquant : scan SYN, scan nmap NSE du site, requêtes web ;
#  - vérifie les événements par module et les alertes par règle dans OpenSearch.
# Usage : ./scripts/check_phase3.ps1   (stack démarrée)
$ErrorActionPreference = 'Continue'   # voir check_phase1.ps1 (stderr natif sous PS 5.1)
Set-Location (Join-Path $PSScriptRoot '..')

function Get-EnvValue($name) {
    ((Get-Content .env | Where-Object { $_ -match "^$name=" }) -replace "^$name=", '').Trim()
}
$osPw  = Get-EnvValue 'OPENSEARCH_ADMIN_PASSWORD'
$start = (Get-Date).ToUniversalTime().AddSeconds(-5).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
function Invoke-OsSearch($index, $body) {
    $body | docker compose exec -T opensearch curl -sk -u "admin:$osPw" -H 'Content-Type: application/json' `
        "https://localhost:9200/$index/_search" --data-binary '@-' | ConvertFrom-Json
}

# --- 1. Rejeu -------------------------------------------------------------------
Write-Host '> compilation de siemctl (première fois : ~1 min)'
Push-Location engine
& cargo build -q --release -p siemctl 2>&1 | Out-Null
& (Join-Path $PSScriptRoot 'export_ca.ps1') | Out-Null   # CA du lab pour le rejeu HTTPS (lot 3)
$siemctl = (Resolve-Path 'target\release\siemctl.exe').Path
Pop-Location
if (-not (Test-Path 'datasets\otrf\psh_lsass_memory_dump_comsvcs.json')) { ./scripts/fetch_datasets.ps1 }
Write-Host '> rejeu Windows (échantillons + dataset réel OTRF)'
& $siemctl replay --source windows tests\samples\windows\powershell_encoded.json tests\samples\windows\ad_account_created.json tests\samples\windows\logon_bruteforce.json datasets\otrf\psh_lsass_memory_dump_comsvcs.json
Write-Host '> rejeu CloudTrail et M365'
& $siemctl replay --source cloudtrail tests\samples\cloudtrail\disable_logging.json
& $siemctl replay --source m365 tests\samples\m365\inbox_forwarding.json

# --- 2. Trafic réel dans le lab -------------------------------------------------
Write-Host '> attaquant : scan de ports SYN (1 000 ports)'
docker compose exec -T attacker nmap -sS -Pn -T4 -p 1-1000 victim-linux 2>$null | Select-String 'open|scanned'
Write-Host '> attaquant : scan nmap NSE du site web (User-Agent Nmap Scripting Engine)'
docker compose exec -T attacker nmap -Pn -p 80 --script http-title,http-headers victim-linux 2>$null | Select-String 'http-title'
Write-Host '> attaquant : requêtes web (navigateur, sqlmap, zone /admin/)'
docker compose exec -T attacker curl -s -o /dev/null -A 'Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0' http://victim-linux/ 2>$null
docker compose exec -T attacker curl -s -o /dev/null -A 'sqlmap/1.8.2#stable (https://sqlmap.org)' 'http://victim-linux/?id=1%27' 2>$null
docker compose exec -T attacker curl -s -o /dev/null http://victim-linux/admin/ 2>$null
Write-Host '> attente du traitement (Suricata, ulogd, Vector, moteur)...'
Start-Sleep -Seconds 25

# --- 3. Vérifications -----------------------------------------------------------
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}

$ev = Invoke-OsSearch 'siem-events-*' (@{ size = 0; query = @{ range = @{ '@timestamp' = @{ gte = $start } } }
    aggs = @{ m = @{ terms = @{ field = 'event.dataset'; size = 50 } } } } | ConvertTo-Json -Depth 10 -Compress)
$ds = @{}; $ev.aggregations.m.buckets | ForEach-Object { $ds[$_.key] = $_.doc_count }
foreach ($d in 'windows.security', 'windows.sysmon_operational', 'windows.powershell', 'aws.cloudtrail', 'o365.audit', 'nginx.access', 'firewall.nftables', 'suricata.eve') {
    Test-Step "Événements $d" { $n = [int]$ds[$d]; if ($n -lt 1) { throw 'aucun' }; "$n" }
}

Test-Step 'Firewall : le scan laisse des refus (FW-DROP) depuis l''attaquant' {
    $r = Invoke-OsSearch 'siem-events-firewall-*' (@{ size = 0; query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $start } } }, @{ term = @{ 'event.action' = 'drop' } }) } }
        aggs = @{ ports = @{ cardinality = @{ field = 'destination.port' } } } } | ConvertTo-Json -Depth 10 -Compress)
    if ($r.hits.total.value -lt 100) { throw "$($r.hits.total.value) refus" }
    "$($r.hits.total.value) paquets refusés, $($r.aggregations.ports.value) ports distincts"
}

$al = Invoke-OsSearch 'siem-alerts-*' (@{ size = 0; query = @{ range = @{ '@timestamp' = @{ gte = $start } } }
    aggs = @{ r = @{ terms = @{ field = 'rule.id'; size = 50 } } } } | ConvertTo-Json -Depth 10 -Compress)
$ac = @{}; $al.aggregations.r.buckets | ForEach-Object { $ac[$_.key] = $_.doc_count }
$rules = [ordered]@{
    'fe4d9e4c-c563-451c-82fe-4bd8032cb996' = 'LSASS comsvcs MiniDump (dataset réel OTRF)'
    'd9bda2c7-65d6-450d-bc1e-fa51f534e1cd' = 'PowerShell -Enc'
    'a83a0cc5-67ad-44b7-951d-be1dc47eef7d' = 'Création de compte AD (4720)'
    '1e481e1b-8c3b-4035-ac92-c6124edb1960' = 'CloudTrail désactivé'
    'bd6d8f0e-bfed-401a-a671-6f3e4def0ed4' = 'M365 : transfert du courrier'
    '07f5542d-0824-48a7-aeae-2cf53cb0c4cf' = 'Scanner web (trafic réel)'
    '83ed8759-ba39-4722-906b-866a4d4055bc' = 'Scan détecté par Suricata (trafic réel)'
}
foreach ($id in $rules.Keys) {
    Test-Step "Alerte '$($rules[$id])'" { $n = [int]$ac[$id]; if ($n -lt 1) { throw 'aucune alerte' }; "$n" }
}
Test-Step 'CloudTrail : StopLogging ET DeleteTrail (2 alertes)' {
    $n = [int]$ac['1e481e1b-8c3b-4035-ac92-c6124edb1960']; if ($n -ne 2) { throw "$n alerte(s)" }; '2'
}
Test-Step 'M365 : la règle légitime (dave, MoveToFolder) n''alerte pas' {
    $r = Invoke-OsSearch 'siem-alerts-*' (@{ size = 0; query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $start } } },
        @{ term = @{ 'rule.id' = 'bd6d8f0e-bfed-401a-a671-6f3e4def0ed4' } },
        @{ term = @{ 'user.name' = 'dave@lab.example' } }) } } } | ConvertTo-Json -Depth 10 -Compress)
    if ($r.hits.total.value -ne 0) { throw "$($r.hits.total.value) alerte(s) pour dave" }
    'aucune alerte pour dave'
}
Test-Step 'Web : le navigateur ordinaire n''alerte pas' {
    $r = Invoke-OsSearch 'siem-alerts-*' (@{ size = 20; _source = @('siem.source_event.user_agent.original'); query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $start } } },
        @{ term = @{ 'rule.id' = '07f5542d-0824-48a7-aeae-2cf53cb0c4cf' } }) } } } | ConvertTo-Json -Depth 10 -Compress)
    $ua = $r.hits.hits | ForEach-Object { $_._source.siem.source_event.user_agent.original }
    if ($ua -match 'Firefox') { throw 'alerte sur Firefox' }
    # Le scan NSE doit être détecté pour lui-même (pas seulement grâce à sqlmap)
    if (-not ($ua -match 'Nmap Scripting Engine')) { throw 'aucune alerte sur le User-Agent Nmap (scripts NSE absents ?)' }
    "$($r.hits.total.value) alerte(s) dont Nmap NSE, aucune sur Firefox"
}
Test-Step 'Suricata : signature ET Open sur le scan NSE' {
    $r = Invoke-OsSearch 'siem-events-suricata-*' (@{ size = 0; query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $start } } }, @{ term = @{ 'event.kind' = 'alert' } }) } }
        aggs = @{ r = @{ terms = @{ field = 'rule.name'; size = 20 } } } } | ConvertTo-Json -Depth 10 -Compress)
    $names = $r.aggregations.r.buckets.key
    if (-not ($names -match '^ET SCAN')) { throw "signatures : $($names -join ' | ')" }
    ($names -join ' | ')
}

if ($fail) { Write-Host "`n$fail vérification(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host "`nPhase 3 : tout est OK" -ForegroundColor Green
