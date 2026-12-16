# Phase 1 : génère de vrais événements Linux dans le lab et vérifie qu'ils
# arrivent normalisés (ECS) dans OpenSearch et dans NATS JetStream.
# Usage : ./scripts/check_phase1.ps1   (depuis la racine du dépôt, stack démarrée)
# 'Continue' : sous Windows PowerShell 5.1, avec 'Stop', le moindre message d'une
# commande native sur stderr (ssh, docker) devient une erreur fatale.
# Les vérifications lèvent leurs propres exceptions (voir Test-Step).
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')

function Get-EnvValue($name) {
    ((Get-Content .env | Where-Object { $_ -match "^$name=" }) -replace "^$name=", '').Trim()
}
$osPw     = Get-EnvValue 'OPENSEARCH_ADMIN_PASSWORD'
$labPw    = Get-EnvValue 'LAB_VICTIM_PASSWORD'
$enginePw = Get-EnvValue 'NATS_ENGINE_PASSWORD'
$start    = (Get-Date).ToUniversalTime().AddSeconds(-5).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')

function Invoke-OsSearch($body) {
    $body | docker compose exec -T opensearch curl -sk -u "admin:$osPw" -H 'Content-Type: application/json' `
        'https://localhost:9200/siem-events-*/_search' --data-binary '@-' | ConvertFrom-Json
}

# --- 1. Génération d'activité réelle depuis l'attaquant -----------------------
$ssh = 'sshpass -e ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -o ConnectTimeout=5 -o PubkeyAuthentication=no -o PreferredAuthentications=password'
Write-Host '> 3 tentatives SSH avec un mauvais mot de passe (alice)'
1..3 | ForEach-Object { docker compose exec -T -e SSHPASS=mauvais-mdp attacker sh -c "$ssh alice@victim-linux true" 2>$null | Out-Null }
Write-Host '> 1 tentative avec un utilisateur inexistant (oracle)'
docker compose exec -T -e SSHPASS=x attacker sh -c "$ssh oracle@victim-linux true" 2>$null | Out-Null
Write-Host '> connexion réussie (alice) + sudo + création/suppression de compte'
docker compose exec -T -e SSHPASS=$labPw attacker sh -c "$ssh alice@victim-linux 'sudo id; sudo useradd -m labtest; sudo userdel -r labtest'" 2>$null | Out-Null
Write-Host '> rejeu des enregistrements auditd'
docker compose exec -T victim-linux replay-auditd

Write-Host '> attente de l''indexation (reduce auditd 1,5 s + refresh 5 s)...'
Start-Sleep -Seconds 12

# --- 2. Vérifications ---------------------------------------------------------
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}

$agg = Invoke-OsSearch (@{
    size  = 0
    query = @{ range = @{ '@timestamp' = @{ gte = $start } } }
    aggs  = @{
        actions = @{ terms = @{ field = 'event.action'; size = 50 } }
        modules = @{ terms = @{ field = 'event.module' } }
    }
} | ConvertTo-Json -Depth 10 -Compress)
$counts = @{}
$agg.aggregations.actions.buckets | ForEach-Object { $counts[$_.key] = $_.doc_count }

$expected = [ordered]@{
    'ssh_login'          = 4   # 3 échecs + 1 succès
    'ssh_invalid_user'   = 1
    'sudo_command'       = 3
    'user_created'       = 1
    'user_deleted'       = 1
    'executed'           = 3   # auditd : id, bash -c curl, cat /etc/shadow
    'authenticated'      = 1
    'logged-in'          = 1
    'ran-command'        = 1
    'added-user-account' = 1
}
foreach ($k in $expected.Keys) {
    Test-Step "event.action=$k" {
        $n = [int]$counts[$k]
        if ($n -lt $expected[$k]) { throw "$n événement(s), attendu >= $($expected[$k])" }
        "$n"
    }
}

Test-Step 'Modules présents' {
    $m = $agg.aggregations.modules.buckets.key
    if (-not ($m -contains 'system' -and $m -contains 'auditd')) { throw "modules : $($m -join ', ')" }
    $m -join ', '
}

Test-Step 'Échecs SSH : outcome + IP source de l''attaquant' {
    $ip = docker inspect -f '{{(index .NetworkSettings.Networks \"siem-lab\").IPAddress}}' siem-attacker
    $r = Invoke-OsSearch (@{ size = 0; query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $start } } },
        @{ term  = @{ 'event.action' = 'ssh_login' } },
        @{ term  = @{ 'event.outcome' = 'failure' } },
        @{ term  = @{ 'source.ip' = $ip } } ) } } } | ConvertTo-Json -Depth 10 -Compress)
    if ($r.hits.total.value -lt 3) { throw "$($r.hits.total.value) échec(s) depuis $ip" }
    "$($r.hits.total.value) échecs depuis $ip"
}

Test-Step 'source.ip typé "ip" (requête CIDR)' {
    $r = Invoke-OsSearch (@{ size = 0; query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $start } } },
        @{ term  = @{ 'source.ip' = '203.0.113.0/24' } } ) } } } | ConvertTo-Json -Depth 10 -Compress)
    if ($r.hits.total.value -lt 1) { throw 'aucun résultat pour 203.0.113.0/24' }
    "$($r.hits.total.value) événement(s) dans 203.0.113.0/24"
}

Test-Step 'auditd : ligne de commande reconstituée (hex décodé)' {
    $r = Invoke-OsSearch (@{ size = 1; _source = @('process.command_line', 'process.working_directory'); query = @{ bool = @{ filter = @(
        @{ range    = @{ '@timestamp' = @{ gte = $start } } },
        @{ wildcard = @{ 'process.command_line' = '*curl -s http://198.51.100.23*' } } ) } } } | ConvertTo-Json -Depth 10 -Compress)
    if ($r.hits.total.value -lt 1) { throw 'commande curl introuvable' }
    "$($r.hits.hits[0]._source.process.command_line) (cwd $($r.hits.hits[0]._source.process.working_directory))"
}

Test-Step 'NATS : sujets du stream EVENTS' {
    # CLI nats de l'image siem-lab/init, avec le certificat client de siem-init (TLS
    # mutuel, lot 3) ; le mot de passe passe par l'environnement, pas en argument.
    $env:SIEM_CHECK_NATS_PW = $enginePw
    try {
        $subjects = docker compose run --rm --no-deps -T -e NATS_URL=tls://nats:4222 -e NATS_CA=/certs/ca.crt `
            -e NATS_CERT=/certs/admin.crt -e NATS_KEY=/certs/admin.key -e NATS_USER=engine `
            -e NATS_PASSWORD=$env:SIEM_CHECK_NATS_PW --entrypoint nats siem-init stream subjects EVENTS --json 2>$null |
            ConvertFrom-Json
    }
    finally { Remove-Item Env:SIEM_CHECK_NATS_PW -ErrorAction SilentlyContinue }
    $names = $subjects.PSObject.Properties.Name
    if (-not ($names -contains 'events.system' -and $names -contains 'events.auditd')) { throw "sujets : $($names -join ', ')" }
    ($subjects.PSObject.Properties | ForEach-Object { "$($_.Name)=$($_.Value)" }) -join ', '
}

if ($fail) { Write-Host "`n$fail vérification(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host "`nPhase 1 : tout est OK" -ForegroundColor Green
