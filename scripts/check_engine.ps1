# Lot 8 : moteur à état persistant, de bout en bout sur le lab.
#  1. bruteforce SSH en DEUX temps avec un redémarrage du moteur au milieu :
#     3 échecs -> état sauvegardé dans NATS KV -> redémarrage -> état repris ->
#     2 échecs -> l'alerte « bruteforce » part quand même (5 échecs en 5 min) ;
#  2. connexion réussie ensuite : alerte « connexion après bruteforce », puis
#     alerte RBA (risque cumulé de l'IP de l'attaquant, 3 règles différentes) ;
#  3. rechargement à chaud : un fichier de règles modifié est relu sans
#     redémarrage, les groupes des corrélations inchangées sont conservés.
# Usage : ./scripts/check_engine.ps1   (stack démarrée ; 15 min après un autre bruteforce)
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
. (Join-Path $PSScriptRoot 'lib\OpenSearch.ps1')
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}
$attackerIp = (docker inspect siem-attacker | ConvertFrom-Json)[0].NetworkSettings.Networks.'siem-lab'.IPAddress
$labPw = Get-SiemEnvValue 'LAB_VICTIM_PASSWORD'
$bruteforce = '16a133d2-dbfa-4fbf-bed4-6822d1da1862'
$thenSuccess = '1339f97e-c78f-4dc3-a3c4-dc7795912826'
$rba = '5b1d0f4e-7c2a-4e8b-9a61-52b3a0e1c0de'

function Invoke-Hydra([string[]]$words) {
    (($words -join "`n") + "`n") | docker compose exec -T attacker sh -c 'cat > /tmp/w.txt' 2>$null
    docker compose exec -T attacker sh -c "hydra -l alice -P /tmp/w.txt -t 1 -f -I ssh://victim-linux 2>&1 | grep -E 'completed'" 2>$null | Out-Null
}
function Get-Alerts($since, $ruleId) {
    $q = @{ size = 20; sort = @(@{ '@timestamp' = 'desc' }); query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $since.UtcDateTime.ToString('o') } } },
        @{ term = @{ 'rule.id' = $ruleId } }) } } } | ConvertTo-Json -Depth 8 -Compress
    $r = Invoke-SiemOpenSearch POST '/siem-alerts-*/_search' $q
    @($r.Body.hits.hits | ForEach-Object { $_._source })
}
function Wait-Alert($since, $ruleId, $seconds = 90) {
    $deadline = (Get-Date).AddSeconds($seconds)
    do { $a = Get-Alerts $since $ruleId; if ($a) { return $a }; Start-Sleep -Seconds 5 } while ((Get-Date) -lt $deadline)
    @()
}
# Instantané courant du moteur (bucket NATS KV CORRELATION), lu avec le compte admin
function Get-EngineState {
    $env:SIEM_CHECK_NATS_PW = Get-SiemEnvValue 'NATS_ADMIN_PASSWORD'
    try {
        $out = docker compose run --rm --no-deps -T -e NATS_URL=tls://nats:4222 -e NATS_CA=/certs/ca.crt -e NATS_CERT=/certs/admin.crt -e NATS_KEY=/certs/admin.key -e NATS_USER=admin `
            -e NATS_PASSWORD=$env:SIEM_CHECK_NATS_PW --entrypoint nats siem-init kv get CORRELATION engine --raw 2>$null
    } finally { Remove-Item env:SIEM_CHECK_NATS_PW }
    ($out -join '') | ConvertFrom-Json
}

$t0 = [DateTimeOffset]::UtcNow.AddSeconds(-5)
if (Get-Alerts $t0.AddMinutes(-15) $bruteforce | Where-Object { $_.source.ip -eq $attackerIp }) {
    Write-Host "Un bruteforce depuis $attackerIp a été détecté il y a moins de 15 min : relancer plus tard." -ForegroundColor Yellow
    exit 2
}

# --- 1. Redémarrage au milieu d'un bruteforce ---------------------------------------
Write-Host "> attaquant ($attackerIp) : 3 mots de passe faux"
Invoke-Hydra @('faux-1', 'faux-2', 'faux-3')
Write-Host '> attente de la sauvegarde de l''état (au plus 30 s après un lot)...'
$saved = $null
$deadline = (Get-Date).AddSeconds(120)
do {
    Start-Sleep -Seconds 10
    $state = Get-EngineState
    $saved = @($state.correlation.groups | Where-Object { $_.rule_id -eq $bruteforce -and $_.group -contains $attackerIp })[0]
} until ($saved -or (Get-Date) -gt $deadline)
Test-Step 'État de corrélation sauvegardé dans NATS KV' {
    if (-not $saved) { throw "aucun groupe « bruteforce » pour $attackerIp dans l'instantané" }
    "schéma v$($state.schema_version), séquence $($state.last_seq), $(@($state.correlation.groups).Count) groupe(s), dont bruteforce/$attackerIp ($(@($saved.state.events).Count) échec(s))"
}
Write-Host '> redémarrage du moteur'
$restartAt = Get-Date
docker compose restart siem-engine 2>&1 | Out-Null
Start-Sleep -Seconds 8
Test-Step 'Moteur redémarré : état repris' {
    $line = docker logs siem-engine --since $restartAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') 2>&1 | Select-String 'état de corrélation repris' | Select-Object -Last 1
    if (-not $line) { throw 'pas de reprise dans les journaux du moteur' }
    $j = $line.Line | ConvertFrom-Json
    "$($j.fields.groups) groupe(s) repris, $($j.fields.dropped) abandonné(s), $($j.fields.entities) entité(s) RBA, séquence $($j.fields.last_seq)"
}
Write-Host "> attaquant : 2 mots de passe faux de plus"
Invoke-Hydra @('faux-4', 'faux-5')
Test-Step 'Bruteforce détecté malgré le redémarrage (3 + 2 échecs)' {
    $a = Wait-Alert $t0 $bruteforce | Where-Object { $_.source.ip -eq $attackerIp }
    if (-not $a) { throw 'aucune alerte bruteforce : l''état n''a pas été repris' }
    "« $($a[0].message) »"
}

# --- 2. Connexion réussie : corrélation puis RBA ------------------------------------------
Write-Host '> attaquant : connexion avec le bon mot de passe'
Invoke-Hydra @($labPw)
Test-Step 'Connexion réussie après bruteforce, puis alerte RBA (risque cumulé)' {
    $s = Wait-Alert $t0 $thenSuccess | Where-Object { $_.source.ip -eq $attackerIp }
    if (-not $s) { throw 'aucune alerte « connexion après bruteforce »' }
    $r = Wait-Alert $t0 $rba 60
    if (-not $r) { throw 'aucune alerte RBA' }
    $mine = @($r | Where-Object { $_.siem.correlation.group.'source.ip' -eq $attackerIp -or $_.siem.correlation.group.'host.name' })[0]
    if (-not $mine) { throw "alertes RBA, mais aucune pour $attackerIp ou l'hôte touché" }
    "« $($mine.rule.name) » : risque $($mine.siem.correlation.value), $(@($mine.siem.correlation.rules).Count) règles contributrices, risque de l'alerte $($mine.event.risk_score)"
}

# --- 3. Rechargement à chaud des règles ---------------------------------------------------
$file = Get-Item 'rules/sigma/correlation/corr_port_scan.yml'
$reloadAt = Get-Date
$file.LastWriteTime = Get-Date
Test-Step 'Rechargement à chaud : règles relues sans redémarrage' {
    $deadline = (Get-Date).AddSeconds(90)
    do {
        Start-Sleep -Seconds 10
        $line = docker logs siem-engine --since $reloadAt.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') 2>&1 | Select-String 'règles rechargées' | Select-Object -Last 1
    } until ($line -or (Get-Date) -gt $deadline)
    if (-not $line) { throw 'pas de rechargement après modification d''un fichier de règles' }
    $j = $line.Line | ConvertFrom-Json
    "$($j.fields.rules) règles, $($j.fields.correlations) corrélations ; groupes conservés : $($j.fields.groups_kept), abandonnés : $($j.fields.groups_dropped)"
}

Write-Host ''
if ($fail -eq 0) { Write-Host 'Moteur à état persistant (lot 8) : tout est OK' -ForegroundColor Green; exit 0 }
Write-Host "$fail vérification(s) en échec" -ForegroundColor Red; exit 1
