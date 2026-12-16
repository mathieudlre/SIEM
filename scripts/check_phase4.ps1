# Phase 4 : corrélation avec état, mapping ATT&CK et threat intel, de bout en bout.
#  - bruteforce SSH RÉEL (hydra) qui finit par trouver le mot de passe ;
#  - scan de ports RÉEL (nmap) vu par le firewall ;
#  - rejeu : bruteforce Windows depuis une IP malveillante connue, PowerShell qui
#    contacte un serveur malveillant, connexions AWS / M365 depuis cette IP.
# Usage : ./scripts/check_phase4.ps1   (stack démarrée)
$ErrorActionPreference = 'Continue'   # voir check_phase1.ps1 (stderr natif sous PS 5.1)
Set-Location (Join-Path $PSScriptRoot '..')

function Get-EnvValue($name) { ((Get-Content .env | Where-Object { $_ -match "^$name=" }) -replace "^$name=", '').Trim() }
$osPw  = Get-EnvValue 'OPENSEARCH_ADMIN_PASSWORD'
$labPw = Get-EnvValue 'LAB_VICTIM_PASSWORD'
$start = (Get-Date).ToUniversalTime().AddSeconds(-5).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
# Corrélations : après un déclenchement, un groupe se tait une fenêtre (jusqu'à 15 min).
# Si le script est relancé dans ce délai, l'alerte valable est celle du passage précédent.
$corrSince = (Get-Date).ToUniversalTime().AddMinutes(-16).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
function Invoke-OsSearch($body) {
    $body | docker compose exec -T opensearch curl -sk -u "admin:$osPw" -H 'Content-Type: application/json' `
        'https://localhost:9200/siem-alerts-*/_search' --data-binary '@-' | ConvertFrom-Json
}
function Get-Alerts($ruleId, $size = 5, $since = $start) {
    Invoke-OsSearch (@{ size = $size; sort = @(@{ '@timestamp' = 'desc' }); query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $since } } }, @{ term = @{ 'rule.id' = $ruleId } }) } } } | ConvertTo-Json -Depth 10 -Compress)
}

$R = @{
    bruteforce     = '16a133d2-dbfa-4fbf-bed4-6822d1da1862'
    bf_success     = '1339f97e-c78f-4dc3-a3c4-dc7795912826'
    port_scan      = '179263d3-1e0e-42fd-8b00-b1e5fbe5a7dc'
    ti_auth        = '80cf12ac-0f4c-4610-87cf-c11ada5921b7'
    ti_outbound    = 'cc4fcb0f-5d65-4937-a3b6-f492eb2141f8'
    cloudtrail     = '1e481e1b-8c3b-4035-ac92-c6124edb1960'
    lsass          = 'fe4d9e4c-c563-451c-82fe-4bd8032cb996'
}
$silent = @('af77814d-d2b8-447a-a0e5-864ab4050b9f', '13045359-d60b-496b-878e-67b26dcf90b0', '5d968166-47d4-41d5-95fa-d512d50a3377')

# --- 1. Attaques réelles dans le lab ---------------------------------------------
Write-Host '> attaquant : bruteforce SSH avec hydra (8 mauvais mots de passe, puis le bon)'
# Liste envoyée par l'entrée standard : pas de guillemets à échapper (Windows
# PowerShell 5.1 les transmet mal aux programmes natifs) et le mot de passe du
# lab n'apparaît sur aucune ligne de commande.
(@('123456', 'password', 'qwerty', 'letmein', 'admin', 'welcome', 'monkey', 'dragon', $labPw) -join "`n") + "`n" |
    docker compose exec -T attacker sh -c 'cat > /tmp/w.txt' 2>$null
docker compose exec -T attacker sh -c "hydra -l alice -P /tmp/w.txt -t 1 -f -I ssh://victim-linux 2>&1 | grep -E 'valid password|completed' | sed 's/password: .*/password: (masqué)/'" 2>$null
Write-Host '> attaquant : scan de ports (firewall)'
docker compose exec -T attacker nmap -sS -Pn -T4 -p 1-200 victim-linux 2>$null | Select-String 'scanned'

# --- 2. Rejeu --------------------------------------------------------------------
Push-Location engine; & cargo build -q --release -p siemctl 2>&1 | Out-Null; $siemctl = (Resolve-Path 'target\release\siemctl.exe').Path; Pop-Location
& (Join-Path $PSScriptRoot 'export_ca.ps1') | Out-Null   # CA du lab pour le rejeu HTTPS (lot 3)
Write-Host '> rejeu : bruteforce Windows depuis 203.0.113.77 (IOC local), PowerShell vers 198.51.100.23, AWS, M365'
& $siemctl replay --source windows tests\samples\windows\logon_bruteforce.json tests\samples\windows\powershell_encoded.json | Select-String 'total'
& $siemctl replay --source cloudtrail tests\samples\cloudtrail\disable_logging.json | Select-String 'total'
& $siemctl replay --source m365 tests\samples\m365\inbox_forwarding.json | Select-String 'total'
Write-Host '> attente du traitement...'
Start-Sleep -Seconds 20

# --- 3. Vérifications --------------------------------------------------------------
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}
$attackerIp = docker inspect -f '{{(index .NetworkSettings.Networks \"siem-lab\").IPAddress}}' siem-attacker

Test-Step 'Les logs SSH de la victime arrivent (non-régression)' {
    $r = (@{ size = 0; query = @{ bool = @{ filter = @(@{ range = @{ '@timestamp' = @{ gte = $start } } },
        @{ term = @{ 'source.ip' = $attackerIp } }, @{ term = @{ 'event.action' = 'ssh_login' } }) } } } | ConvertTo-Json -Depth 10 -Compress) |
        docker compose exec -T opensearch curl -sk -u "admin:$osPw" -H 'Content-Type: application/json' 'https://localhost:9200/siem-events-system-*/_search' --data-binary '@-' | ConvertFrom-Json
    if ($r.hits.total.value -lt 9) { throw "$($r.hits.total.value) tentative(s) SSH indexée(s), 9 attendues : la chaîne rsyslog -> Vector est-elle cassée ?" }
    "$($r.hits.total.value) tentatives SSH indexées (8 échecs + 1 succès)"
}

Test-Step 'Corrélation : bruteforce SSH réel (event_count)' {
    $a = (Get-Alerts $R.bruteforce 20 -since $corrSince).hits.hits._source | Where-Object { $_.siem.correlation.group.'source.ip' -eq $attackerIp }
    if (-not $a) { throw "aucune alerte pour $attackerIp" }
    "$(@($a).Count) alerte(s), $($a[0].siem.correlation.value) échecs en $($a[0].siem.correlation.timespan) depuis $attackerIp"
}
Test-Step 'Corrélation : succès APRÈS le bruteforce SSH (temporal_ordered, chaînage)' {
    $a = (Get-Alerts $R.bf_success 20 -since $corrSince).hits.hits._source | Where-Object { $_.siem.correlation.group.'source.ip' -eq $attackerIp }
    if (-not $a) { throw "aucune alerte pour $attackerIp" }
    "risque $($a[0].event.risk_score) ; facteurs : $($a[0].siem.risk_factors -join ' | ')"
}
Test-Step 'Corrélation : scan de ports réel (value_count, ports distincts)' {
    $a = (Get-Alerts $R.port_scan -since $corrSince).hits.hits._source | Where-Object { $_.siem.correlation.group.'source.ip' -eq $attackerIp }
    if (-not $a) { throw "aucune alerte pour $attackerIp" }
    "$($a[0].siem.correlation.value) ports distincts en $($a[0].siem.correlation.timespan)"
}
Test-Step 'Corrélation : bruteforce Windows puis succès (rejeu)' {
    $a = (Get-Alerts $R.bf_success 20 -since $corrSince).hits.hits._source | Where-Object { $_.siem.correlation.group.'source.ip' -eq '203.0.113.77' }
    if (-not $a) { throw 'aucune alerte pour 203.0.113.77' }
    if ($a[0].event.risk_score -ne 100) { throw "risque $($a[0].event.risk_score), attendu 100 (high + corrélation + TI + actif critique)" }
    "risque 100 ; facteurs : $($a[0].siem.risk_factors -join ' | ')"
}
Test-Step 'Threat intel : connexions réussies depuis 203.0.113.77 (Windows, AWS, M365)' {
    $a = (Get-Alerts $R.ti_auth 20).hits.hits._source
    $mods = $a | ForEach-Object { $_.siem.source_event.event.module } | Sort-Object -Unique
    foreach ($m in 'windows', 'aws', 'o365') { if ($mods -notcontains $m) { throw "module manquant : $m (vus : $($mods -join ','))" } }
    $e = $a[0].threat.enrichments[0]
    "$(@($a).Count) alerte(s) [$($mods -join ', ')] ; indicateur $($e.indicator.ip) ($($e.indicator.provider), $($e.indicator.confidence)) sur $($e.matched.field)"
}
Test-Step 'Threat intel : connexion sortante vers 198.51.100.23 (Sysmon 3)' {
    $a = (Get-Alerts $R.ti_outbound).hits.hits._source
    if (-not $a) { throw 'aucune alerte' }
    "$($a[0].message)"
}
Test-Step 'ATT&CK v20 : CloudTrail -> T1685.002 Disable or Modify Cloud Log / Defense Impairment' {
    $a = (Get-Alerts $R.cloudtrail).hits.hits._source | Select-Object -First 1
    if (-not $a) { throw 'aucune alerte' }
    $t = $a.threat
    if ($t.technique.subtechnique.name -notcontains 'Disable or Modify Cloud Log' -or $t.tactic.name -notcontains 'Defense Impairment') {
        throw "technique=$($t.technique.subtechnique.id -join ',') $($t.technique.subtechnique.name -join ',') tactique=$($t.tactic.name -join ',')"
    }
    "$($t.technique.id) $($t.technique.name) > $($t.technique.subtechnique.id) $($t.technique.subtechnique.name) [$($t.tactic.id) $($t.tactic.name)]"
}
Test-Step 'Règles de base silencieuses (aucune alerte par échec individuel)' {
    $r = Invoke-OsSearch (@{ size = 0; query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $start } } }, @{ terms = @{ 'rule.id' = $silent } }) } } } | ConvertTo-Json -Depth 10 -Compress)
    if ($r.hits.total.value -ne 0) { throw "$($r.hits.total.value) alerte(s) de règles de base" }
    'aucune'
}
Test-Step 'Pas de tempête : une alerte de bruteforce par entité et par fenêtre' {
    $a = (Get-Alerts $R.bruteforce 50 $corrSince).hits.hits._source | Group-Object { $_.siem.correlation.group.'source.ip' }
    if (-not $a) { throw 'aucune alerte de bruteforce : rien à vérifier' }
    $over = $a | Where-Object { $_.Count -gt 1 }
    if ($over) { throw ($over | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join ', ' }
    ($a | ForEach-Object { "$($_.Name)=1" }) -join ', '
}
Test-Step 'Métriques de corrélation et de threat intel' {
    $m = (Invoke-WebRequest -UseBasicParsing http://localhost:9100/metrics).Content
    foreach ($n in 'siem_correlation_groups', 'siem_intel_event_matches_total') { if ($m -notmatch $n) { throw "absente : $n" } }
    $g = [regex]::Match($m, '(?m)^siem_correlation_groups (\d+)').Groups[1].Value
    "$g groupe(s) de corrélation en mémoire"
}

if ($fail) { Write-Host "`n$fail vérification(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host "`nPhase 4 : tout est OK" -ForegroundColor Green
