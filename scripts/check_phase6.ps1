# Phase 6 : réponse automatisée (SOAR) de bout en bout, UNIQUEMENT dans le lab.
#  1. dry-run (réglage par défaut) : une alerte produit une action SIMULÉE, rien ne change ;
#  2. passage TEMPORAIRE en approval, par une variable d'environnement de cette session
#     (.env reste en dry-run ; le mode auto n'est jamais utilisé) ;
#  3. bruteforce SSH réel (hydra) : blocage de l'IP de l'attaquant et désactivation
#     d'alice proposés ; approbation -> effet vérifié ; retour arrière -> effet annulé ;
#  4. curl | sh sur la victime (rejeu auditd) : isolement réseau ; l'attaquant est
#     coupé, les logs arrivent toujours ; levée de la quarantaine ;
#  5. sécurité : API sans jeton ou sans en-tête anti-CSRF, agent piloté depuis l'attaquant ;
#  6. retour en dry-run : une action encore en attente ne peut plus être exécutée.
# Lot 4 : décisions par des comptes NOMINATIFS temporaires (deux « responder », un
# « viewer ») ; isolement soumis aux quatre yeux ; journal d'audit chaîné vérifié.
# Toutes les actions sont défaites à la fin (nettoyage de secours si une étape échoue).
# Usage : ./scripts/check_phase6.ps1   (stack démarrée ; 15 min entre deux exécutions :
#         c'est le délai de silence des corrélations de bruteforce après un déclenchement)
$ErrorActionPreference = 'Continue'   # voir check_phase1.ps1 (stderr natif sous PS 5.1)
Set-Location (Join-Path $PSScriptRoot '..')

function Get-EnvValue($name) { ((Get-Content .env | Where-Object { $_ -match "^$name=" }) -replace "^$name=", '').Trim() }
$osPw  = Get-EnvValue 'OPENSEARCH_ADMIN_PASSWORD'
$labPw = Get-EnvValue 'LAB_VICTIM_PASSWORD'
. (Join-Path $PSScriptRoot 'lib\SiemUsers.ps1')

# --- Outils ----------------------------------------------------------------------
# Réponses JSON sans charset : décodées explicitement en UTF-8 (voir check_phase5.ps1)
# $Token : jeton personnel (par défaut, celui du 1er compte « responder »)
function Invoke-Soar($path, $method = 'GET', [switch]$NoAuth, [switch]$NoCsrf, $Token = $script:tokR1) {
    $h = @{}
    if (-not $NoAuth) { $h.Authorization = "Bearer $Token" }
    if ($method -eq 'POST' -and -not $NoCsrf) { $h['X-SIEM-Request'] = 'check_phase6' }
    $r = Invoke-WebRequest -UseBasicParsing -Method $method "http://localhost:9104$path" -Headers $h
    [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()) | ConvertFrom-Json
}
# Code HTTP et message d'une requête censée échouer
function Get-SoarError([scriptblock]$call) {
    try { & $call | Out-Null; return @{ code = 200; body = '' } }
    catch { return @{ code = [int]$_.Exception.Response.StatusCode; body = "$($_.ErrorDetails.Message)" } }
}
function Get-Actions { $list = Invoke-Soar '/api/actions'; foreach ($a in $list) { $a } }
# Attend (60 s max) les actions créées depuis $since qui satisfont $filter
function Wait-Actions($since, [scriptblock]$filter, $count = 1) {
    $deadline = (Get-Date).AddSeconds(60)
    do {
        $found = @(Get-Actions | Where-Object { [DateTimeOffset]::Parse($_.'@timestamp') -ge $since } | Where-Object $filter)
        if ($found.Count -ge $count) { return $found }
        Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    $found
}
function Invoke-Victim($cmd) { docker compose exec -T victim-linux sh -c $cmd 2>&1 }
# État d'un port de la victime vu par l'attaquant : open, closed ou filtered
function Get-PortState($port) {
    $out = docker compose exec -T attacker nmap -Pn -n -p $port --max-retries 1 --host-timeout 20s victim-linux 2>$null
    $m = [regex]::Match(($out -join "`n"), "$port/tcp\s+(\w+)")
    if ($m.Success) { $m.Groups[1].Value } else { 'filtered' }
}
function Test-Blocked($ip) { (Invoke-Victim 'nft list set inet lab_fw blocklist4') -match [regex]::Escape($ip) }
function Test-Quarantine { (Invoke-Victim 'nft list tables') -match 'lab_quarantine' }
function Get-AliceStatus { ((Invoke-Victim 'passwd -S alice') -split '\s+')[1] }   # P : actif, L : verrouillé
function Get-MaxMode { $l = docker logs siem-soar 2>&1 | Select-String '"max_mode":"([a-z-]+)"' | Select-Object -Last 1; if ($l) { $l.Matches[0].Groups[1].Value } }
# Recrée siem-soar avec un plafond donné ; $null : valeur de .env (dry-run)
function Set-SoarMode($mode) {
    if ($mode) { $env:SOAR_MAX_MODE = $mode } else { Remove-Item env:SOAR_MAX_MODE -ErrorAction SilentlyContinue }
    docker compose up -d siem-soar 2>&1 | Out-Null
    $deadline = (Get-Date).AddSeconds(60)
    do {
        Start-Sleep -Seconds 2
        $ok = (docker inspect -f '{{.State.Health.Status}}' siem-soar 2>$null) -eq 'healthy'
    } until ($ok -or (Get-Date) -gt $deadline)
    Write-Host "> siem-soar redémarré : SOAR_MAX_MODE=$(Get-MaxMode)"
}
function Invoke-Decision($id, $verb, $Token = $script:tokR1) {
    $env:SIEM_API_TOKEN = $Token
    try { $out = & $siemctl soar $verb $id 2>&1 } finally { Remove-Item env:SIEM_API_TOKEN -ErrorAction SilentlyContinue }
    Write-Host "  siemctl soar $verb : $out"
}

$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}

# cargo : celui du PATH, sinon l'installation rustup par défaut
$cargo = if (Get-Command cargo -ErrorAction SilentlyContinue) { 'cargo' } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
Push-Location engine; & $cargo build -q --release -p siemctl 2>&1 | Out-Null; $siemctl = (Resolve-Path 'target\release\siemctl.exe').Path; Pop-Location
& (Join-Path $PSScriptRoot 'export_ca.ps1') | Out-Null   # CA du lab pour siemctl audit verify
$attackerIp = (docker inspect siem-attacker | ConvertFrom-Json)[0].NetworkSettings.Networks.'siem-lab'.IPAddress
Write-Host "> attaquant du lab : $attackerIp"

# Délai de silence des corrélations : une alerte de bruteforce récente empêcherait
# la nouvelle de partir, et le SOAR n'aurait rien à proposer.
$recent = '{"size":1,"sort":[{"@timestamp":"desc"}],"query":{"bool":{"filter":[{"range":{"@timestamp":{"gte":"now-15m"}}},{"terms":{"rule.id":["16a133d2-dbfa-4fbf-bed4-6822d1da1862","1339f97e-c78f-4dc3-a3c4-dc7795912826"]}},{"term":{"source.ip":"' + $attackerIp + '"}}]}}}' |
    docker compose exec -T opensearch curl -sk -u "admin:$osPw" -H 'Content-Type: application/json' 'https://localhost:9200/siem-alerts-*/_search' --data-binary '@-' | ConvertFrom-Json
if ($recent.hits.hits) {
    $next = ([DateTimeOffset]::Parse($recent.hits.hits[0]._source.'@timestamp')).AddMinutes(15).ToLocalTime().ToString('HH:mm')
    Write-Host "Un bruteforce depuis $attackerIp a déjà été détecté il y a moins de 15 min : relancer après $next." -ForegroundColor Yellow
    exit 2
}

# Comptes nominatifs temporaires (supprimés à la fin du script)
$tokR1 = New-CheckUser 'check-responder' 'responder'
$tokR2 = New-CheckUser 'check-responder2' 'responder'
$tokV  = New-CheckUser 'check-viewer' 'viewer'
$tokA  = New-CheckUser 'check-admin' 'admin'
Write-Host '> comptes temporaires : check-responder, check-responder2 (responder), check-viewer (viewer), check-admin (admin)'

# --- 1. dry-run : rien n'est exécuté ----------------------------------------------
Set-SoarMode $null
Wait-SoarUser $tokV
$t1 = [DateTimeOffset]::UtcNow.AddSeconds(-5)
Write-Host '> victime : curl | sh (rejeu auditd) avec le SOAR en dry-run'
Invoke-Victim 'replay-auditd' | Out-Null
$simulated = Wait-Actions $t1 { $_.playbook.id -eq 'isolate-host-c2' }
Test-Step 'dry-run par défaut : action simulée, aucun effet' {
    if ((Get-MaxMode) -ne 'dry-run') { throw "SOAR_MAX_MODE effectif : $(Get-MaxMode) (dry-run attendu, voir .env)" }
    if (-not $simulated) { throw "aucune action proposée pour l'alerte curl | sh" }
    if ($simulated[0].status -ne 'simulated' -or $simulated[0].mode -ne 'dry-run') { throw "statut $($simulated[0].status), mode $($simulated[0].mode)" }
    if (Test-Quarantine) { throw 'la victime est en quarantaine alors que le SOAR est en dry-run' }
    "« $($simulated[0].history[-1].detail) » ; victime non isolée"
}

$cleanup = $false
try {
    # --- 2. Mode approval, temporairement ----------------------------------------
    Set-SoarMode 'approval'

    # --- 3. Bruteforce : blocage d'IP et désactivation de compte ------------------
    $t3 = [DateTimeOffset]::UtcNow.AddSeconds(-5)
    Write-Host '> attaquant : bruteforce SSH avec hydra (8 mauvais mots de passe, puis le bon)'
    (@('123456', 'password', 'qwerty', 'letmein', 'admin', 'welcome', 'monkey', 'dragon', $labPw) -join "`n") + "`n" |
        docker compose exec -T attacker sh -c 'cat > /tmp/w.txt' 2>$null
    docker compose exec -T attacker sh -c "hydra -l alice -P /tmp/w.txt -t 1 -f -I ssh://victim-linux 2>&1 | grep -E 'valid password|completed' | sed 's/password: .*/password: (masqué)/'" 2>$null
    $blocks  = Wait-Actions $t3 { $_.playbook.id -eq 'block-bruteforce-source' -and $_.action.target -eq $attackerIp } 2
    $disable = @(Wait-Actions $t3 { $_.playbook.id -eq 'disable-compromised-account' -and $_.action.target -eq 'alice' })
    # Le blocage à approuver : celui de l'alerte « bruteforce puis succès » (même alerte
    # que la désactivation) ; l'autre (bruteforce seul) reste en attente pour l'étape 6.
    $block = $blocks | Where-Object { $disable -and $_.alert.id -eq $disable[0].alert.id } | Select-Object -First 1
    $spare = $blocks | Where-Object { $_.id -ne $block.id } | Select-Object -First 1

    Test-Step 'Actions proposées et en attente de validation, sans effet' {
        if (-not $block -or -not $disable) { throw "blocage : $(@($blocks).Count) action(s), désactivation : $($disable.Count)" }
        $bad = @($blocks + $disable | Where-Object { $_.status -ne 'pending_approval' })
        if ($bad) { throw "statut inattendu : $($bad[0].status) ($($bad[0].history[-1].detail))" }
        if (Test-Blocked $attackerIp) { throw 'IP déjà bloquée avant toute validation' }
        if ((Get-AliceStatus) -ne 'P') { throw 'alice déjà verrouillée avant toute validation' }
        "$(@($blocks).Count) blocage(s) de $attackerIp et 1 désactivation d'alice en attente ; expiration $([DateTimeOffset]::Parse($block.expires_at).ToLocalTime().ToString('HH:mm'))"
    }
    if ($block -and $disable) {
        $cleanup = $true
        Write-Host '> approbation du blocage et de la désactivation'
        Invoke-Decision $block.id 'approve'
        Invoke-Decision $disable[0].id 'approve'
        Test-Step 'Blocage approuvé : IP dans le firewall, SSH coupé pour l''attaquant' {
            $a = Invoke-Soar "/api/actions/$($block.id)"
            if ($a.status -ne 'executed') { throw "statut $($a.status) : $($a.history[-1].detail)" }
            if (-not (Test-Blocked $attackerIp)) { throw "$attackerIp absente du set blocklist4" }
            $p = Get-PortState 22
            if ($p -ne 'filtered') { throw "port 22 vu par l'attaquant : $p" }
            if ($a.history[-1].by -ne 'check-responder') { throw "décision signée par « $($a.history[-1].by) » au lieu du compte authentifié" }
            "« $($a.result) » ; port 22 vu par l'attaquant : $p ; approuvé par $($a.history[-1].by) (compte authentifié)"
        }
        Test-Step 'Désactivation approuvée : compte alice verrouillé' {
            $a = Invoke-Soar "/api/actions/$($disable[0].id)"
            if ($a.status -ne 'executed') { throw "statut $($a.status) : $($a.history[-1].detail)" }
            $s = Get-AliceStatus
            if ($s -ne 'L') { throw "passwd -S alice : $s" }
            "« $($a.result) » ; passwd -S alice : $s"
        }
        Write-Host '> retour arrière des deux actions'
        Invoke-Decision $block.id 'rollback'
        Invoke-Decision $disable[0].id 'rollback'
        Test-Step 'Retour arrière : IP débloquée, compte réactivé' {
            foreach ($id in $block.id, $disable[0].id) {
                $a = Invoke-Soar "/api/actions/$id"
                if ($a.status -ne 'rolled_back') { throw "$($a.action.type) : statut $($a.status) : $($a.history[-1].detail)" }
            }
            if (Test-Blocked $attackerIp) { throw "$attackerIp toujours bloquée" }
            $p = Get-PortState 22; $s = Get-AliceStatus
            if ($p -ne 'open' -or $s -ne 'P') { throw "port 22 : $p, alice : $s" }
            $h = (Invoke-Soar "/api/actions/$($block.id)").history.status -join ' -> '
            "port 22 : $p, alice : $s ; historique du blocage : $h"
        }
    }

    # --- 4. Isolement d'hôte ---------------------------------------------------------
    $t4 = [DateTimeOffset]::UtcNow.AddSeconds(-5)
    Write-Host '> victime : curl | sh (rejeu auditd) avec le SOAR en approval'
    Invoke-Victim 'replay-auditd' | Out-Null
    $iso = @(Wait-Actions $t4 { $_.playbook.id -eq 'isolate-host-c2' -and $_.status -eq 'pending_approval' })
    Test-Step 'Isolement proposé pour victim-linux' {
        if (-not $iso) { throw 'aucune action isolate_host en attente' }
        "action $($iso[0].id) : « $($iso[0].history[-1].detail) »"
    }
    if ($iso) {
        $before = Get-PortState 80
        # Quatre yeux (ADR-0006) : une seule personne ne suffit pas, deux fois non plus
        Invoke-Decision $iso[0].id 'approve' $tokR1
        Test-Step 'Quatre yeux : une approbation ne suffit pas, la même personne ne compte qu''une fois' {
            $a = Invoke-Soar "/api/actions/$($iso[0].id)"
            if ($a.status -ne 'pending_approval' -or @($a.approvals).Count -ne 1) { throw "après une approbation : $($a.status), $(@($a.approvals).Count) approbation(s)" }
            if (Test-Quarantine) { throw 'quarantaine posée après une seule approbation' }
            $e = Get-SoarError { Invoke-Soar "/api/actions/$($iso[0].id)/approve" 'POST' -Token $tokR1 }
            if ($e.code -ne 409 -or $e.body -notmatch 'autre personne') { throw "2e approbation par la même personne : HTTP $($e.code) $($e.body)" }
            "1/2 après check-responder ; sa 2e approbation : HTTP $($e.code)"
        }
        Invoke-Decision $iso[0].id 'approve' $tokR2
        Test-Step 'Quarantaine : attaquant coupé, logs toujours transmis' {
            $a = Invoke-Soar "/api/actions/$($iso[0].id)"
            if ($a.status -ne 'executed') { throw "statut $($a.status) : $($a.history[-1].detail)" }
            if (-not (Test-Quarantine)) { throw 'table nftables lab_quarantine absente' }
            $p = Get-PortState 80
            if ($before -ne 'open' -or $p -ne 'filtered') { throw "port 80 vu par l'attaquant : $before avant, $p pendant" }
            # Une ligne de syslog écrite PENDANT la quarantaine doit arriver dans OpenSearch
            $probe = "sonde-quarantaine-$([guid]::NewGuid().ToString('N').Substring(0, 8))"
            Invoke-Victim "logger -t phase6 $probe" | Out-Null
            $q = '{"size":1,"query":{"match_phrase":{"message":"' + $probe + '"}}}'
            $hit = $null
            foreach ($i in 1..10) {
                Start-Sleep -Seconds 3
                $hit = ($q | docker compose exec -T opensearch curl -sk -u "admin:$osPw" -H 'Content-Type: application/json' 'https://localhost:9200/siem-events-*/_search' --data-binary '@-' | ConvertFrom-Json).hits.hits
                if ($hit) { break }
            }
            if (-not $hit) { throw "la sonde syslog $probe n'est pas arrivée dans OpenSearch" }
            "port 80 vu par l'attaquant : $before -> $p ; sonde syslog reçue pendant la quarantaine"
        }
        Invoke-Decision $iso[0].id 'rollback'
        Test-Step 'Levée de la quarantaine' {
            $a = Invoke-Soar "/api/actions/$($iso[0].id)"
            if ($a.status -ne 'rolled_back') { throw "statut $($a.status) : $($a.history[-1].detail)" }
            if (Test-Quarantine) { throw 'table lab_quarantine toujours présente' }
            $p = Get-PortState 80
            if ($p -ne 'open') { throw "port 80 vu par l'attaquant : $p" }
            "port 80 : $p"
        }
    }

    # --- 5. Sécurité de la chaîne de réponse -------------------------------------------
    Test-Step 'API : compte, rôle et en-tête anti-CSRF exigés' {
        $e1 = Get-SoarError { Invoke-Soar '/api/actions' -NoAuth }
        $e2 = Get-SoarError { Invoke-Soar "/api/actions/$($spare.id)/approve" 'POST' -NoCsrf }
        $e3 = Get-SoarError { Invoke-Soar "/api/actions/$($spare.id)/approve" 'POST' -Token $tokV }
        $e4 = Get-SoarError { Invoke-Soar '/api/actions' -Token 'siem_jeton-invente' }
        if ($e1.code -ne 401) { throw "sans jeton : HTTP $($e1.code)" }
        if ($e2.code -ne 403) { throw "sans X-SIEM-Request : HTTP $($e2.code)" }
        if ($e3.code -ne 403) { throw "viewer qui approuve : HTTP $($e3.code)" }
        if ($e4.code -ne 401) { throw "jeton inventé : HTTP $($e4.code)" }
        $n = @((Invoke-Soar '/api/actions' -Token $tokV) | ForEach-Object { $_ }).Count
        "sans jeton : 401 ; jeton inventé : 401 ; sans X-SIEM-Request : 403 ; viewer : lecture OK ($n actions), approbation 403"
    }
    Test-Step 'Agent : refuse les ordres venant de l''attaquant (TLS mutuel)' {
        # L'attaquant n'a pas de certificat client de la CA du lab : la connexion doit
        # être refusée pendant la poignée de main TLS, avant toute réponse HTTP.
        # (-k : l'attaquant ne vérifie pas le serveur, ce qui ne l'aide pas.)
        # Script passé sur l'entrée standard : Windows PowerShell 5.1 retire les
        # guillemets doubles des arguments des commandes natives.
        $sh = @'
curl -sk -o /dev/null -w 'http=%{http_code}' -H 'Authorization: Bearer devine-moi' -d '{}' https://victim-linux:7070/v1/release; echo " exit=$?"
curl -s -o /dev/null -w 'http=%{http_code}' http://victim-linux:7070/v1/status; echo " exit=$?"
'@
        $out = @($sh.Replace("`r", '') | docker compose exec -T attacker sh 2>$null)
        if ($out.Count -lt 2) { throw "sortie inattendue : $($out -join ' | ')" }
        # HTTPS sans certificat client : aucune réponse HTTP, curl en échec
        if ($out[0] -notmatch 'http=000' -or $out[0] -match 'exit=0\b') { throw "HTTPS : $($out[0])" }
        # En clair, l'agent ne répond plus du tout en HTTP
        if ($out[1] -notmatch 'http=000') { throw "HTTP en clair : $($out[1])" }
        "HTTPS sans certificat client : connexion refusée ($($out[0])) ; HTTP en clair : aucune réponse ($($out[1]))"
    }
    Test-Step 'API interne du SOAR : fermée à l''attaquant (TLS mutuel, lot 6b)' {
        # Le SOAR est sur le réseau du lab (pour joindre les agents) : avant le lot 6b,
        # son API répondait à l'attaquant en HTTP (DEBT-12).
        $sh = @'
curl -sk -o /dev/null -w 'http=%{http_code}' -X POST -H 'Content-Type: application/json' -d '{"actor":"intrus"}' https://siem-soar:9102/v1/actions/x/approve; echo " exit=$?"
curl -s -o /dev/null -w 'http=%{http_code}' http://siem-soar:9102/health; echo " exit=$?"
'@
        $out = @($sh.Replace("`r", '') | docker compose exec -T attacker sh 2>$null)
        if ($out.Count -lt 2) { throw "sortie inattendue : $($out -join ' | ')" }
        if ($out[0] -notmatch 'http=000' -or $out[0] -match 'exit=0\b') { throw "HTTPS : $($out[0])" }
        if ($out[1] -notmatch 'http=000') { throw "HTTP en clair : $($out[1])" }
        "HTTPS sans certificat : refusé ($($out[0])) ; HTTP : aucune réponse ($($out[1]))"
    }
}
finally {
    # Nettoyage de secours (accès direct de l'opérateur au lab), si une étape a échoué
    if ($cleanup) {
        if (Test-Quarantine) { Write-Host '! nettoyage : levée de la quarantaine' -ForegroundColor Yellow; Invoke-Victim 'nft delete table inet lab_quarantine' | Out-Null }
        if (Test-Blocked $attackerIp) { Write-Host '! nettoyage : déblocage de l''attaquant' -ForegroundColor Yellow; Invoke-Victim "nft delete element inet lab_fw blocklist4 { $attackerIp }" | Out-Null }
        if ((Get-AliceStatus) -eq 'L') { Write-Host '! nettoyage : déverrouillage d''alice' -ForegroundColor Yellow; Invoke-Victim 'usermod -U alice' | Out-Null }
    }
    # --- 6. Retour au réglage de .env (dry-run) ------------------------------------------
    Set-SoarMode $null
}

Test-Step 'Retour en dry-run : une action en attente ne peut plus être exécutée' {
    if (-not $spare) { throw 'pas d''action en attente pour ce test' }
    $e = Get-SoarError { Invoke-Soar "/api/actions/$($spare.id)/approve" 'POST' }
    if ($e.code -ne 409 -or $e.body -notmatch 'SOAR_MAX_MODE') { throw "approbation : HTTP $($e.code) $($e.body)" }
    Invoke-Decision $spare.id 'reject'
    $a = Invoke-Soar "/api/actions/$($spare.id)"
    if ($a.status -ne 'rejected') { throw "statut après refus : $($a.status)" }
    "approbation refusée (« $(($e.body | ConvertFrom-Json).error) »), puis action refusée par l'analyste"
}
Test-Step 'État final du lab : rien ne reste appliqué' {
    $left = @()
    if (Test-Quarantine) { $left += 'quarantaine' }
    if (Test-Blocked $attackerIp) { $left += "blocage de $attackerIp" }
    if ((Get-AliceStatus) -ne 'P') { $left += 'alice verrouillée' }
    if ($left) { throw ($left -join ', ') }
    if ((Get-MaxMode) -ne 'dry-run') { throw "SOAR_MAX_MODE effectif : $(Get-MaxMode)" }
    'pas de quarantaine, pas de blocage, alice active ; SOAR revenu en dry-run'
}
Test-Step 'Journal d''audit (PostgreSQL) : décisions signées et chaîne intacte' {
    # Lot 6b : décisions journalisées par siem-api, faits du SOAR transmis en mTLS
    $since = $t1.UtcDateTime.ToString('yyyy-MM-ddTHH:mm:ss')
    $sql = "SELECT actor || ':' || action || ':' || (doc::json->>'outcome') FROM audit_log WHERE actor LIKE 'check-%' OR (actor = 'siem-soar' AND at >= '$since')"
    $acts = @(docker compose exec -T postgres psql -U postgres -d siem -At -c $sql 2>$null)
    foreach ($need in 'check-responder:soar.approve.request:success', 'check-responder:soar.approve:success', 'check-responder2:soar.approve:success', 'check-responder:soar.approve:failure', 'check-viewer:authz.denied:denied') {
        if ($acts -notcontains $need) { throw "absent du journal : $need" }
    }
    $soarFacts = @($acts | Where-Object { $_ -like 'siem-soar:*' }).Count
    if ($soarFacts -eq 0) { throw 'aucun fait du SOAR dans le journal en base' }
    $v = Invoke-RestMethod http://localhost:9104/api/audit/verify -Headers @{ Authorization = "Bearer $tokA" }
    if (-not $v.intact) { throw "chaîne rompue : $($v.first_break | ConvertTo-Json -Compress)" }
    "$($acts.Count - $soarFacts) décision(s) des comptes de vérification, $soarFacts fait(s) du SOAR ; chaîne intacte ($($v.records) enregistrements)"
}
Remove-CheckUsers

Write-Host ''
Write-Host 'Validation des actions : http://localhost:9104 (siem-api ; compte nominatif : siemctl user add <nom> --role responder)'
if ($fail -eq 0) { Write-Host 'Phase 6 OK' -ForegroundColor Green; exit 0 }
Write-Host "$fail vérification(s) en échec" -ForegroundColor Red; exit 1
