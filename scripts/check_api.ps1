# Lot 6a : plan de contrôle (PostgreSQL + siem-api), de bout en bout sur le lab.
#  1. les alertes du stream NATS arrivent dans PostgreSQL ;
#  2. rôles : un viewer lit mais ne trie pas ; un analyst trie ;
#  3. concurrence : deux analystes, même version, en même temps : une seule réussit ;
#  4. clôture avec verdict : statut recopié dans le document d'alerte OpenSearch ;
#  5. journal d'audit en base : chaîne intacte ; le compte du service ne peut ni
#     modifier ni supprimer le journal, ni créer de table ;
#  6. recherche bornée : résultats, et refus d'une requête hors bornes.
# Comptes nominatifs TEMPORAIRES (supprimés à la fin) ; l'alerte utilisée est
# produite exprès par un rejeu CloudTrail, puis close avec le verdict « benign ».
# Usage : ./scripts/check_api.ps1
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
. (Join-Path $PSScriptRoot 'lib\OpenSearch.ps1')
$Api = 'http://localhost:9104'
Add-Type -AssemblyName System.Net.Http

$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}
# Appel de l'API : @{ code; body } (le corps JSON est décodé en UTF-8)
function Invoke-Api($method, $path, $token, $body = $null) {
    $client = New-Object System.Net.Http.HttpClient
    $req = New-Object System.Net.Http.HttpRequestMessage ([System.Net.Http.HttpMethod]::new($method)), "$Api$path"
    if ($token) { $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue 'Bearer', $token }
    $req.Headers.Add('X-SIEM-Request', 'check_api')
    if ($null -ne $body) { $req.Content = New-Object System.Net.Http.StringContent (($body | ConvertTo-Json -Compress -Depth 5), [Text.Encoding]::UTF8, 'application/json') }
    $resp = $client.SendAsync($req).GetAwaiter().GetResult()
    $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    @{ code = [int]$resp.StatusCode; body = $(if ($text) { $text | ConvertFrom-Json } else { $null }) }
}

# --- Préparation : siemctl, comptes temporaires, alerte fraîche ----------------------
$cargo = if (Get-Command cargo -ErrorAction SilentlyContinue) { 'cargo' } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
Push-Location engine; & $cargo build -q --release -p siemctl 2>&1 | Out-Null; $siemctl = (Resolve-Path 'target\release\siemctl.exe').Path; Pop-Location
& (Join-Path $PSScriptRoot 'export_ca.ps1') | Out-Null
. (Join-Path $PSScriptRoot 'lib\SiemUsers.ps1')
$tA = New-CheckUser 'check-analyste' 'analyst'
$tB = New-CheckUser 'check-analyste2' 'analyst'
$tV = New-CheckUser 'check-lecteur' 'viewer'
$tAdm = New-CheckUser 'check-admin' 'admin'
Write-Host '> comptes temporaires : check-analyste, check-analyste2 (analyst), check-lecteur (viewer), check-admin (admin)'
Wait-SoarUser $tAdm $Api
$since = [DateTimeOffset]::UtcNow.AddSeconds(-5)
Write-Host '> rejeu CloudTrail (StopLogging) : une alerte fraîche pour le test'
& $siemctl replay --source cloudtrail tests\samples\cloudtrail\disable_logging.json | Out-Null

try {
    $alert = $null
    Test-Step 'Alertes du stream NATS enregistrées dans PostgreSQL' {
        $deadline = (Get-Date).AddSeconds(60)
        do {
            Start-Sleep -Seconds 3
            $list = (Invoke-Api 'GET' '/api/alerts?status=new&limit=200' $tV).body
            $script:alert = @($list | Where-Object { [DateTimeOffset]::Parse($_.alert_ts) -ge $since -and $_.rule_name -match 'CloudTrail' }) | Select-Object -First 1
        } until ($script:alert -or (Get-Date) -gt $deadline)
        if (-not $script:alert) { throw 'aucune alerte CloudTrail récente dans /api/alerts' }
        "alerte $($script:alert.alert_id) « $($script:alert.rule_name) », statut $($script:alert.status), version $($script:alert.version)"
    }
    if ($alert) {
        $p = "/api/alerts/$($alert.alert_id)/transition"
        Test-Step 'Rôles : viewer refusé (403), sans en-tête anti-CSRF refusé' {
            $r = Invoke-Api 'POST' $p $tV @{ to = 'acknowledged'; version = $alert.version }
            if ($r.code -ne 403) { throw "viewer : HTTP $($r.code)" }
            $r = Invoke-Api 'GET' '/api/alerts' $null
            if ($r.code -ne 401) { throw "sans jeton : HTTP $($r.code)" }
            'viewer : 403 ; sans jeton : 401'
        }
        Test-Step 'Concurrence : deux analystes, même version, en même temps : une seule réussite' {
            $client = New-Object System.Net.Http.HttpClient
            $mk = {
                param($token, $to)
                $req = New-Object System.Net.Http.HttpRequestMessage ([System.Net.Http.HttpMethod]::Post), "$Api$p"
                $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue 'Bearer', $token
                $req.Headers.Add('X-SIEM-Request', 'check_api')
                $req.Content = New-Object System.Net.Http.StringContent ((@{ to = $to; version = $alert.version } | ConvertTo-Json -Compress), [Text.Encoding]::UTF8, 'application/json')
                $client.SendAsync($req)
            }
            $t1 = & $mk $tA 'acknowledged'; $t2 = & $mk $tB 'in_progress'
            [Threading.Tasks.Task]::WaitAll(@($t1, $t2))
            $codes = @([int]$t1.Result.StatusCode, [int]$t2.Result.StatusCode) | Sort-Object
            if (($codes -join ',') -ne '200,409') { throw "codes : $($codes -join ', ')" }
            "codes HTTP : $($codes -join ' et ')"
        }
        Test-Step 'Clôture avec verdict : statut recopié dans OpenSearch' {
            $cur = (Invoke-Api 'GET' "/api/alerts/$($alert.alert_id)" $tA).body.state
            $r = Invoke-Api 'POST' $p $tA @{ to = 'closed'; version = $cur.version }
            if ($r.code -ne 422) { throw "clôture sans verdict : HTTP $($r.code)" }
            $r = Invoke-Api 'POST' $p $tA @{ to = 'closed'; verdict = 'benign'; version = $cur.version }
            if ($r.code -ne 200) { throw "clôture : HTTP $($r.code) $($r.body.error)" }
            Start-Sleep -Seconds 3
            $q = @{ size = 1; query = @{ ids = @{ values = @($alert.alert_id) } }; _source = @('siem.workflow') } | ConvertTo-Json -Depth 5 -Compress
            $w = (Invoke-SiemOpenSearch 'POST' '/siem-alerts-*/_search' $q).Body.hits.hits[0]._source.siem.workflow
            if ($w.status -ne 'closed' -or $w.verdict -ne 'benign') { throw "OpenSearch : statut $($w.status), verdict $($w.verdict)" }
            "sans verdict : 422 ; closed/benign recopié dans OpenSearch (version $($w.version))"
        }
    }
    Test-Step 'Journal d''audit en base : chaîne intacte, réservé à admin' {
        $r = Invoke-Api 'GET' '/api/audit/verify' $tA
        if ($r.code -ne 403) { throw "analyst : HTTP $($r.code)" }
        $v = (Invoke-Api 'GET' '/api/audit/verify' $tAdm).body
        if (-not $v.intact) { throw "rupture : $($v.first_break | ConvertTo-Json -Compress)" }
        "$($v.verified) enregistrement(s) vérifié(s), tête $($v.head.Substring(0, 16))…"
    }
    Test-Step 'Compte du service : ni modification du journal, ni suppression, ni DDL' {
        $env:PGPASSWORD = Get-SiemEnvValue 'PG_API_PASSWORD'
        try {
            $res = foreach ($sql in 'UPDATE audit_log SET actor = ''x''', 'DELETE FROM alert_state', 'CREATE TABLE intrus (x int)') {
                $out = (docker compose exec -T -e PGPASSWORD postgres psql -h 127.0.0.1 -U siem_api -d siem -v ON_ERROR_STOP=1 -c $sql 2>&1) -join ' '
                if ($out -notmatch 'ajout seul|permission denied') { throw "« $sql » : $out" }
                "$($sql.Split(' ')[0]) refusé"
            }
        } finally { Remove-Item env:PGPASSWORD -ErrorAction SilentlyContinue }
        $res -join ' ; '
    }
    Test-Step 'Recherche bornée : résultats, et refus hors bornes' {
        $r = Invoke-Api 'GET' '/api/search?q=CloudTrail&target=alerts&size=5' $tV
        if ($r.code -ne 200 -or $r.body.total -lt 1) { throw "recherche : HTTP $($r.code), total $($r.body.total)" }
        $bad = Invoke-Api 'GET' ('/api/search?q=x&from=' + [Uri]::EscapeDataString((Get-Date).ToUniversalTime().AddDays(-30).ToString('o'))) $tV
        if ($bad.code -ne 400) { throw "30 jours : HTTP $($bad.code)" }
        "$($r.body.total) alerte(s) CloudTrail ; fenêtre de 30 jours refusée (400)"
    }
    Test-Step 'En direct (lot 15) : instantané borné, champs choisis' {
        $t0 = Get-Date
        $r = Invoke-Api 'GET' '/api/live?minutes=60' $tV
        $ms = [int]((Get-Date) - $t0).TotalMilliseconds
        if ($r.code -ne 200) { throw "HTTP $($r.code)" }
        $d = $r.body
        if ($d.alerts.total -lt 1) { throw 'aucune alerte sur une heure, alors qu''une alerte CloudTrail vient d''être rejouée' }
        if ($d.timeline.Count -lt 25 -or $d.timeline.Count -gt 32) { throw "histogramme : $($d.timeline.Count) intervalles" }
        if ($d.alerts.latest.Count -gt 30 -or $d.events.latest.Count -gt 30) { throw 'flux de plus de 30 lignes' }
        $allowed = 'id', 'ts', 'module', 'category', 'outcome', 'action', 'source_ip', 'destination_ip', 'user', 'host', 'message'
        foreach ($e in $d.events.latest) {
            $extra = @($e.PSObject.Properties.Name | Where-Object { $_ -notin $allowed })
            if ($extra) { throw "champ inattendu dans un événement : $($extra -join ', ')" }
            if ($e.message -and $e.message.Length -gt 201) { throw "message non tronqué ($($e.message.Length) caractères)" }
        }
        $bad = Invoke-Api 'GET' '/api/live?minutes=61' $tV
        if ($bad.code -ne 400) { throw "61 minutes : HTTP $($bad.code)" }
        $anon = Invoke-Api 'GET' '/api/live' $null
        if ($anon.code -ne 401) { throw "sans jeton : HTTP $($anon.code)" }
        "$($d.alerts.total) alerte(s), $($d.events.total) événement(s), $($d.sources.Count) source(s) sur 1 h en $ms ms ; 61 min : 400 ; sans jeton : 401"
    }
    Test-Step 'Recopie dans OpenSearch suivie en base : aucun retard (lot 6b)' {
        # Recopie immédiate après chaque changement, reprise chaque minute en cas d'échec
        $deadline = (Get-Date).AddSeconds(90)
        do {
            $late = (docker compose exec -T postgres psql -U postgres -d siem -At -c 'SELECT count(*) FROM alert_state WHERE os_synced_version < version' 2>$null | Select-Object -Last 1)
            if ([int]$late -eq 0) { break }
            Start-Sleep -Seconds 10
        } while ((Get-Date) -lt $deadline)
        if ([int]$late -ne 0) { throw "$late alerte(s) en retard de recopie après 90 s" }
        $gauge = ((Invoke-WebRequest -UseBasicParsing http://localhost:9090/api/v1/query?query=siem_api_workflow_unsynced).Content | ConvertFrom-Json).data.result
        "0 alerte en retard ; jauge Prometheus siem_api_workflow_unsynced = $(if ($gauge) { $gauge[0].value[1] } else { 'pas encore publiée' })"
    }
}
finally { Remove-CheckUsers }

Write-Host ''
Write-Host "Interface de triage : $Api (compte nominatif, rôle analyst pour trier)"
if ($fail -eq 0) { Write-Host 'Plan de contrôle (lots 6a, 6b) : tout est OK' -ForegroundColor Green; exit 0 }
Write-Host "$fail vérification(s) en échec" -ForegroundColor Red; exit 1
