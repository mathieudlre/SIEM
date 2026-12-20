# Phase 7 : tests et durcissement.
#  1. qualité du code : cargo fmt, clippy (warnings = erreurs), cargo test, tests Vector ;
#  2. TLS : le certificat d'OpenSearch est signé par la CA du lab et vérifié ;
#  3. comptes : plus aucun compte de démo, identifiants publics refusés, chaque
#     service limité à SES index ;
#  4. conteneurs durcis : non root, aucune capacité, pas d'élévation ;
#  5. aucun secret de .env dans les fichiers versionnés ;
#  6. la chaîne complète fonctionne toujours (simulate_attacks.sh -> alertes).
# Usage : ./scripts/check_phase7.ps1   (stack démarrée)
$ErrorActionPreference = 'Continue'   # voir check_phase1.ps1 (stderr natif sous PS 5.1)
Set-Location (Join-Path $PSScriptRoot '..')

function Get-EnvValue($name) { ((Get-Content .env | Where-Object { $_ -match "^$name=" }) -replace "^$name=", '').Trim() }
$cargo = if (Get-Command cargo -ErrorAction SilentlyContinue) { 'cargo' } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
# siemctl : comptes nominatifs temporaires du contrôle SOAR (lot 4)
Push-Location engine; & $cargo build -q --release -p siemctl 2>&1 | Out-Null; $siemctl = (Resolve-Path 'target\release\siemctl.exe').Path; Pop-Location
. (Join-Path $PSScriptRoot 'lib\SiemUsers.ps1')
& (Join-Path $PSScriptRoot 'export_ca.ps1') | Out-Null   # CA du lab pour siemctl audit verify
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}
# Requête HTTPS vers OpenSearch DEPUIS le réseau du SIEM, certificat vérifié par la CA
# du lab. Identifiants (1re ligne) et corps JSON (la suite) passent par l'entrée
# standard : Windows PowerShell 5.1 retire les guillemets doubles des arguments
# passés aux programmes natifs, et peut ajouter un BOM et des CR (retirés par tr).
# Renvoie la réponse, puis le code HTTP sur la dernière ligne.
function Invoke-OsAs($user, $password, $method, $path, $body = '') {
    $script = 'IFS= read -r cred; cred=$(printf %s $cred | tr -d ''\r\357\273\277''); curl -s --cacert /usr/share/opensearch/config/certs/ca.crt -u $cred -H Content-Type:application/json -X ' + $method + " 'https://opensearch:9200$path' --data-binary @- -w '\n%{http_code}'"
    "${user}:$password`n$body" | docker compose exec -T opensearch sh -c $script 2>$null
}
function Get-Code($out) { [int](@($out)[-1]) }

# --- 1. Qualité du code -------------------------------------------------------------
$casesRoot = $PWD
Push-Location engine
Test-Step 'cargo fmt --check' { & $cargo fmt --all -- --check 2>&1 | Out-Null; if ($LASTEXITCODE) { throw 'code non formaté (cargo fmt --all)' }; 'code formaté' }
Test-Step 'cargo clippy (warnings = erreurs)' {
    $out = & $cargo clippy --workspace --all-targets -- -D warnings 2>&1
    if ($LASTEXITCODE) { throw (($out | Select-String '^(warning|error)' | Select-Object -First 3) -join ' | ') }
    'aucun avertissement'
}
Test-Step 'cargo test (règles, corrélation, Sigma, SOAR, agent...)' {
    $out = & $cargo test --workspace 2>&1
    $n = ($out | Select-String 'test result: ok\. (\d+) passed' | ForEach-Object { [int]$_.Matches[0].Groups[1].Value } | Measure-Object -Sum).Sum
    $cases = "$(@(Get-ChildItem $casesRoot\tests\detection -Recurse -Filter *.json).Count) cas de détection, $(@(Get-ChildItem $casesRoot\tests\correlation -Directory).Count) scénarios de corrélation"
    if ($LASTEXITCODE) { throw (($out | Select-String -CaseSensitive 'FAILED|panicked' | Select-Object -First 3) -join ' | ') }
    "$n tests, dont $cases"
}
Pop-Location
Test-Step 'Tests Vector (normalisation ECS)' {
    $out = & powershell -NoProfile -ExecutionPolicy Bypass -File scripts\test_vector.ps1 2>&1
    if ($LASTEXITCODE) { throw (($out | Select-Object -Last 3) -join ' | ') }
    ($out | Select-String 'passed|réussi|OK' | Select-Object -Last 1).Line.Trim()
}

# --- 2. TLS -------------------------------------------------------------------------------
Test-Step 'TLS : certificat d''OpenSearch signé par la CA du lab' {
    # Depuis un AUTRE conteneur (image siem-lab/init, qui a openssl), par le nom de service
    $out = docker compose run --rm --no-deps -T --entrypoint sh siem-init -c 'echo | openssl s_client -connect opensearch:9200 -servername opensearch -verify_hostname opensearch -CAfile /certs/ca.crt 2>&1; true' 2>$null
    $txt = $out -join "`n"
    if ($txt -notmatch 'Verify return code: 0') { throw "vérification refusée : $([regex]::Match($txt, 'Verify return code: .*').Value)" }
    if ($txt -notmatch 'issuer=.*SIEM lab CA') { throw 'émetteur inattendu (certificat de démo ?)' }
    if ($txt -match 'kirk|esnode|node-0\.example') { throw 'certificat de démo encore présent' }
    'émetteur « SIEM lab CA », vérification OK'
}
Test-Step 'TLS : les services vérifient le certificat (plus d''option « insecure »)' {
    $cfg = docker compose config 2>$null
    $bad = @($cfg | Select-String 'TLS_INSECURE: "true"|verify_certificate: false|VERIFICATIONMODE: none')
    $bad += @(Select-String -Path collectors\vector\conf.d\*.yaml -Pattern 'verify_certificate:\s*false')
    if ($bad) { throw ($bad | Select-Object -First 2 | ForEach-Object { $_.Line.Trim() }) -join ' | ' }
    'Vector (ca_file), moteur et SOAR (OPENSEARCH_CA_FILE), Dashboards (verificationMode full)'
}

# --- 3. Comptes ---------------------------------------------------------------------------
$adminPw = Get-EnvValue 'OPENSEARCH_ADMIN_PASSWORD'
Test-Step 'Comptes : plus de comptes de démo (kibanaserver gardé, mot de passe secret)' {
    $out = Invoke-OsAs 'admin' $adminPw 'GET' '/_plugins/_security/api/internalusers'
    $users = (($out | Select-Object -SkipLast 1) -join '' | ConvertFrom-Json).PSObject.Properties.Name | Sort-Object
    $demo = $users | Where-Object { $_ -in 'kibanaro', 'logstash', 'readall', 'snapshotrestore', 'anomalyadmin', 'siem-dashboards' }
    if ($demo) { throw "comptes de démo présents : $($demo -join ', ')" }
    "comptes : $($users -join ', ')"
}
Test-Step 'Comptes : identifiants publics de la démo refusés' {
    $codes = foreach ($c in @('admin:admin', 'kibanaserver:kibanaserver', 'readall:readall')) {
        $u, $p = $c -split ':'; "$c=$(Get-Code (Invoke-OsAs $u $p 'GET' '/'))"
    }
    if ($codes -notmatch '=401$' -or ($codes | Where-Object { $_ -notmatch '=401$' })) { throw ($codes -join ', ') }
    $codes -join ', '
}
Test-Step 'Moindre privilège : chaque service limité à ses index' {
    $v = Get-EnvValue 'OPENSEARCH_VECTOR_PASSWORD'; $e = Get-EnvValue 'OPENSEARCH_ENGINE_PASSWORD'; $s = Get-EnvValue 'OPENSEARCH_SOAR_PASSWORD'
    $tests = @(
        @('siem-vector', $v, 'POST', '/siem-alerts-phase7-test/_doc', '{"a":1}', 403, 'Vector écrit une fausse alerte'),
        @('siem-vector', $v, 'GET', '/_plugins/_security/api/internalusers', '', 403, 'Vector lit les comptes'),
        @('siem-engine', $e, 'DELETE', '/siem-events-phase7-test', '', 403, 'le moteur supprime un index'),
        @('siem-soar', $s, 'POST', '/siem-events-*/_search', '{"size":0}', 403, 'le SOAR lit les événements'),
        @('siem-soar', $s, 'POST', '/siem-soar-actions/_search', '{"size":0}', 200, 'le SOAR lit son journal')
    )
    $res = foreach ($t in $tests) {
        $code = Get-Code (Invoke-OsAs $t[0] $t[1] $t[2] $t[3] $t[4])
        if ($code -ne $t[5]) { throw "$($t[6]) : HTTP $code (attendu $($t[5]))" }
        "$($t[6]) -> $code"
    }
    $res -join ' ; '
}

# --- 3 ter bis. Comptes analystes nominatifs (lot 4, ADR-0006) -----------------------------
Test-Step 'Comptes analystes : soc_analyst lit sans écrire, soc_engineer lit aussi l''audit' {
    $b = New-Object byte[] 18; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    $pw = 'Aa1!' + [Convert]::ToBase64String($b)
    $env:SIEM_NEW_PASSWORD = $pw
    try {
        ./scripts/add_os_user.ps1 -Name check-analyste -Role soc_analyst | Out-Null
        ./scripts/add_os_user.ps1 -Name check-ingenieur -Role soc_engineer | Out-Null
        Start-Sleep -Seconds 2
        $tests = @(
            @('check-analyste', 'POST', '/siem-alerts-*/_search', '{"size":0}', 200, 'analyste lit les alertes'),
            @('check-analyste', 'POST', '/siem-alerts-check/_doc', '{"a":1}', 403, 'analyste écrit une alerte'),
            @('check-analyste', 'POST', '/siem-audit/_search', '{"size":0}', 403, 'analyste lit l''audit'),
            @('check-ingenieur', 'POST', '/siem-audit/_search', '{"size":0}', 200, 'ingénieur lit l''audit'),
            @('check-ingenieur', 'DELETE', '/siem-audit/_doc/check-inexistant', '', 403, 'ingénieur supprime dans l''audit')
        )
        $res = foreach ($t in $tests) {
            $code = Get-Code (Invoke-OsAs $t[0] $pw $t[1] $t[2] $t[3])
            if ($code -ne $t[4]) { throw "$($t[5]) : HTTP $code (attendu $($t[4]))" }
            "$($t[5]) -> $code"
        }
        $res -join ' ; '
    }
    finally {
        Remove-Item env:SIEM_NEW_PASSWORD -ErrorAction SilentlyContinue
        foreach ($u in 'check-analyste', 'check-ingenieur') { ./scripts/add_os_user.ps1 -Name $u -Remove 2>$null | Out-Null }
    }
}

# --- 3 quater. Journal d'audit chaîné (lot 4, ADR-0008 ; en base depuis le lot 6b) -------
# L'index OpenSearch siem-audit n'est plus qu'un historique (lots 4 à 6a) : le SOAR n'y a
# plus AUCUN droit d'écriture. Droits testés sur un document qui N'EXISTE PAS (un droit
# accordé répondrait 404 ou 201, un refus 403) : le vrai journal n'est jamais touché.
# Détection d'une modification : sur une COPIE de l'historique, supprimée ensuite.
Test-Step 'Journal d''audit historique (OpenSearch) : figé ; modification détectée' {
    $s = Get-EnvValue 'OPENSEARCH_SOAR_PASSWORD'
    $del = Get-Code (Invoke-OsAs 'siem-soar' $s 'DELETE' '/siem-audit/_doc/check-inexistant')
    $upd = Get-Code (Invoke-OsAs 'siem-soar' $s 'POST' '/siem-audit/_update/check-inexistant' '{"doc":{"actor":"x"}}')
    $put = Get-Code (Invoke-OsAs 'siem-soar' $s 'PUT' '/siem-audit/_doc/check-inexistant' '{"actor":"x"}')
    if ($del -ne 403 -or $upd -ne 403 -or $put -ne 403) { throw "le SOAR peut supprimer ($del), modifier ($upd) ou écrire ($put) dans l'historique" }
    # ... ni par _bulk (droits vérifiés élément par élément)
    $bulk = Invoke-OsAs 'siem-soar' $s 'POST' '/siem-audit/_bulk' ('{"delete":{"_id":"check-inexistant"}}' + "`n")
    $item = ((($bulk | Select-Object -SkipLast 1) -join '') | ConvertFrom-Json).items[0].delete.status
    if ($item -ne 403) { throw "suppression par _bulk : $item" }
    $rights = "SOAR : écriture 403, suppression 403, _update 403, _bulk 403"
    $copy = 'check-audit-copie'
    $adminPw = Get-EnvValue 'OPENSEARCH_ADMIN_PASSWORD'
    $count = (((Invoke-OsAs 'admin' $adminPw 'GET' '/siem-audit/_count') | Select-Object -SkipLast 1) -join '' | ConvertFrom-Json).count
    if (-not $count) { return "$rights ; historique vide (installation postérieure au lot 6b) : falsification testée sur la chaîne en base par les tests Rust" }
    try {
        Invoke-OsAs 'admin' $adminPw 'DELETE' "/$copy" | Out-Null
        $r = Invoke-OsAs 'admin' $adminPw 'POST' '/_reindex?refresh=true' ('{"source":{"index":"siem-audit"},"dest":{"index":"' + $copy + '"}}')
        if ((Get-Code $r) -ne 200) { throw "copie du journal : $r" }
        $before = (& $siemctl audit verify --index $copy 2>&1) -join ' ; '
        if ($LASTEXITCODE -ne 0 -or $before -notmatch '[1-9]\d* enregistrement') { throw "copie intacte : $before" }
        # falsification : l'auteur du 1er enregistrement est remplacé
        $r = Invoke-OsAs 'admin' $adminPw 'POST' "/$copy/_update_by_query?refresh=true" '{"query":{"term":{"seq":1}},"script":{"source":"ctx._source.actor = params.a","params":{"a":"mallory"}}}'
        if ((Get-Code $r) -ne 200 -or ((($r | Select-Object -SkipLast 1) -join '') | ConvertFrom-Json).updated -ne 1) { throw "falsification de la copie : $r" }
        $after = (& $siemctl audit verify --index $copy 2>&1) -join ' ; '
        if ($LASTEXITCODE -eq 0 -or $after -notmatch 'RUPTURE au numéro 1') { throw "falsification non détectée : $after" }
    } finally { Invoke-OsAs 'admin' $adminPw 'DELETE' "/$copy" | Out-Null }
    "$rights ; copie intacte : OK ; copie falsifiée : « $(([regex]::Match($after, 'RUPTURE[^;]*')).Value.Trim()) »"
}

# --- 3 bis. Comptes NATS (lot 1) --------------------------------------------------------
# CLI nats de l'image siem-lab/init, sur le réseau du SIEM. Le mot de passe passe par
# l'environnement (jamais en argument). Tests NON destructifs : une lecture d'un stream
# interdit, et une suppression visant un stream qui N'EXISTE PAS (un compte autorisé
# reçoit « stream not found », un compte interdit n'obtient aucune réponse).
function Invoke-NatsAs($user, $password, [string[]]$natsArgs) {
    $env:SIEM_CHECK_NATS_PW = $password
    try {
        $out = docker compose run --rm --no-deps -T -e NATS_URL=tls://nats:4222 -e NATS_CA=/certs/ca.crt -e NATS_CERT=/certs/admin.crt -e NATS_KEY=/certs/admin.key -e NATS_USER=$user `
            -e NATS_PASSWORD=$env:SIEM_CHECK_NATS_PW --entrypoint nats siem-init --timeout 3s @natsArgs 2>&1
    } finally { Remove-Item env:SIEM_CHECK_NATS_PW }
    ($out | Select-Object -Last 1) -as [string]
}
Test-Step 'NATS : seul « admin » administre JetStream' {
    $tests = @(
        @('vector', 'NATS_VECTOR_PASSWORD', @('stream', 'info', 'EVENTS'), $false, 'vector lit EVENTS'),
        @('vector', 'NATS_VECTOR_PASSWORD', @('stream', 'rm', 'SIEM_CHECK_NO_SUCH_STREAM', '-f'), $false, 'vector supprime un stream'),
        @('engine', 'NATS_ENGINE_PASSWORD', @('stream', 'info', 'ALERTS'), $false, 'engine lit ALERTS'),
        @('engine', 'NATS_ENGINE_PASSWORD', @('stream', 'rm', 'SIEM_CHECK_NO_SUCH_STREAM', '-f'), $false, 'engine supprime un stream'),
        @('admin', 'NATS_ADMIN_PASSWORD', @('stream', 'rm', 'SIEM_CHECK_NO_SUCH_STREAM', '-f'), $true, 'admin (témoin)')
    )
    $res = foreach ($t in $tests) {
        $line = Invoke-NatsAs $t[0] (Get-EnvValue $t[1]) $t[2]
        $answered = $line -match 'not found'          # réponse de l'API = droit accordé
        if ($answered -ne $t[3]) { throw "$($t[4]) : $(if ($answered) { 'AUTORISÉ' } else { 'refusé' }) ($line)" }
        "$($t[4]) : $(if ($answered) { 'autorisé' } else { 'refusé' })"
    }
    $res -join ' ; '
}

# --- 3 ter. TLS interne (lot 3, ADR-0007) ------------------------------------------------
Test-Step 'NATS : TLS mutuel exigé (clients chiffrés, certificat obligatoire)' {
    # Tous les clients connectés sont en TLS (monitoring NATS, port local 8222)
    $conns = (Invoke-RestMethod 'http://127.0.0.1:8222/connz?auth=true').connections
    if (-not $conns) { throw 'aucune connexion NATS' }
    $plain = @($conns | Where-Object { -not $_.tls_version })
    if ($plain) { throw "client(s) en clair : $(($plain | ForEach-Object { $_.name }) -join ', ')" }
    # Bon mot de passe admin, CA du lab, mais SANS certificat client : refusé
    $env:SIEM_CHECK_NATS_PW = Get-EnvValue 'NATS_ADMIN_PASSWORD'
    try {
        $out = docker compose run --rm --no-deps -T -e NATS_URL=tls://nats:4222 -e NATS_CA=/certs/ca.crt -e NATS_USER=admin `
            -e NATS_PASSWORD=$env:SIEM_CHECK_NATS_PW --entrypoint nats siem-init --timeout 3s stream ls -n 2>&1
    } finally { Remove-Item env:SIEM_CHECK_NATS_PW }
    $out = ($out -join ' ')
    if ($out -notmatch 'certificate required') { throw "réponse inattendue sans certificat client : $out" }
    $names = ($conns | ForEach-Object { "$($_.name) ($($_.tls_version))" }) -join ', '
    "en TLS : $names ; admin sans certificat client : refusé"
}

# --- 4. Conteneurs durcis ------------------------------------------------------------------
Test-Step 'Conteneurs Rust : non root, aucune capacité, pas d''élévation' {
    $res = foreach ($c in 'siem-engine', 'siem-notify', 'siem-soar', 'siem-api') {
        $h = (docker inspect $c | ConvertFrom-Json)[0].HostConfig
        if ($h.CapDrop -notcontains 'ALL') { throw "$c : capacités non retirées" }
        if ($h.SecurityOpt -notcontains 'no-new-privileges:true') { throw "$c : no-new-privileges absent" }
        $w = docker exec $c sh -c 'touch /usr/local/bin/x 2>&1; id -u' 2>&1
        if (($w -join ' ') -notmatch 'Permission denied') { throw "$c : écriture possible dans /usr/local/bin ($w)" }
        if (@($w)[-1] -eq '0') { throw "$c : tourne en root" }
        "$c (uid $(@($w)[-1]))"
    }
    "$($res -join ', ') : écriture refusée"
}

# --- 5. Secrets -------------------------------------------------------------------------------
Test-Step 'Aucun secret de .env dans les fichiers versionnés' {
    if (git ls-files .env) { throw '.env est versionné !' }
    $keys = git ls-files | Where-Object { $_ -match '\.(key|pem|p12|pfx)$' }
    if ($keys) { throw "clés versionnées : $($keys -join ', ')" }
    $values = Get-Content .env | Where-Object { $_ -match '^[A-Z_]*(PASSWORD|TOKEN|KEY|WEBHOOK_URL)=(.{12,})$' } | ForEach-Object { $Matches[2].Trim() }
    $found = foreach ($val in $values) { git grep -l -F -e $val 2>$null }
    if ($found) { throw "valeur secrète trouvée dans : $(($found | Sort-Object -Unique) -join ', ')" }
    "$($values.Count) secret(s) de .env cherché(s) dans $(@(git ls-files).Count) fichiers versionnés : aucun"
}

# --- 6. La chaîne fonctionne toujours -----------------------------------------------------
$start = (Get-Date).ToUniversalTime().AddSeconds(-5).ToString('yyyy-MM-ddTHH:mm:ss.fffZ')
# Git Bash (le « bash » du PATH Windows est souvent celui de WSL, sans docker)
$gitBash = Join-Path $env:ProgramFiles 'Git\bin\bash.exe'
if (-not (Test-Path $gitBash)) { $gitBash = 'bash' }
Write-Host '> simulate_attacks.sh powershell cloudtrail'
& $gitBash scripts/simulate_attacks.sh powershell cloudtrail 2>&1 | Select-String '^\s+\d+\s' | ForEach-Object { Write-Host "  $($_.Line.Trim())" }
Test-Step 'Chaîne complète : événements -> alertes, avec les comptes dédiés' {
    $q = '{"size":0,"query":{"range":{"@timestamp":{"gte":"' + $start + '"}}},"aggs":{"r":{"terms":{"field":"rule.name"}}}}'
    $out = Invoke-OsAs 'admin' $adminPw 'POST' '/siem-alerts-*/_search' $q
    $r = ($out | Select-Object -SkipLast 1) -join '' | ConvertFrom-Json
    $rules = $r.aggregations.r.buckets.key
    if (-not ($rules -match 'PowerShell') -or -not ($rules -match 'CloudTrail')) { throw "alertes : $($rules -join ', ')" }
    $health = Invoke-OsAs 'admin' $adminPw 'POST' '/siem-health-*/_search' '{"size":0,"query":{"range":{"@timestamp":{"gte":"now-2m"}}}}'
    $h = (($health | Select-Object -SkipLast 1) -join '' | ConvertFrom-Json).hits.total.value
    if ($h -lt 1) { throw 'aucun document de santé récent' }
    "$($r.hits.total.value) alerte(s) : $($rules -join ' ; ') ; $h document(s) de santé en 2 min"
}
Test-Step 'Dashboards et SOAR connectés avec leurs comptes' {
    $auth = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("admin:$adminPw"))
    $st = (Invoke-RestMethod http://localhost:5601/api/status -Headers @{ Authorization = $auth }).status.overall.state
    if ($st -ne 'green') { throw "Dashboards : état $st" }
    # Compte nominatif temporaire en lecture seule (lot 4), supprimé aussitôt
    $tok = New-CheckUser 'check-viewer7' 'viewer'
    try {
        Wait-SoarUser $tok
        $n = @(((Invoke-WebRequest -UseBasicParsing http://localhost:9104/api/actions -Headers @{ Authorization = "Bearer $tok" }).Content | ConvertFrom-Json) | ForEach-Object { $_ }).Count
    } finally { Remove-CheckUsers }
    "Dashboards : $st ; journal SOAR lisible avec un compte viewer ($n action(s))"
}

Write-Host ''
if ($fail -eq 0) { Write-Host 'Phase 7 OK' -ForegroundColor Green; exit 0 }
Write-Host "$fail vérification(s) en échec" -ForegroundColor Red; exit 1
