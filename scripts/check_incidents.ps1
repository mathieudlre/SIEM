# Lot 7 : gestion des incidents, de bout en bout sur le lab.
#  1. bruteforce SSH RÉEL (hydra) depuis l'attaquant : ses alertes sont regroupées
#     automatiquement dans UN incident (règle same-source-ip) ;
#  2. cycle de vie : transition interdite refusée, clôture sans motif refusée ;
#     commentaire, tâche, preuve hachée, puis clôture motivée ;
#  3. incident clos : plus de rattachement ; rapport Markdown ; MTTA et MTTR ;
#  4. timeline et preuves en ajout seul pour le compte du service ; journal d'audit intact.
# Comptes nominatifs TEMPORAIRES (supprimés à la fin). L'incident de test est clos
# avec le motif « vérification check_incidents.ps1 ».
# Usage : ./scripts/check_incidents.ps1   (stack démarrée ; 15 min après un autre bruteforce)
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
function Invoke-Api($method, $path, $token, $body = $null) {
    $client = New-Object System.Net.Http.HttpClient
    $req = New-Object System.Net.Http.HttpRequestMessage ([System.Net.Http.HttpMethod]::new($method)), "$Api$path"
    if ($token) { $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue 'Bearer', $token }
    $req.Headers.Add('X-SIEM-Request', 'check_incidents')
    if ($null -ne $body) { $req.Content = New-Object System.Net.Http.StringContent (($body | ConvertTo-Json -Compress -Depth 5), [Text.Encoding]::UTF8, 'application/json') }
    $resp = $client.SendAsync($req).GetAwaiter().GetResult()
    $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    $json = $null; try { if ($text) { $json = $text | ConvertFrom-Json } } catch { }
    @{ code = [int]$resp.StatusCode; body = $json; text = $text; headers = $resp.Content.Headers }
}

$cargo = if (Get-Command cargo -ErrorAction SilentlyContinue) { 'cargo' } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
Push-Location engine; & $cargo build -q --release -p siemctl 2>&1 | Out-Null; $siemctl = (Resolve-Path 'target\release\siemctl.exe').Path; Pop-Location
. (Join-Path $PSScriptRoot 'lib\SiemUsers.ps1')
$attackerIp = (docker inspect siem-attacker | ConvertFrom-Json)[0].NetworkSettings.Networks.'siem-lab'.IPAddress
$key = "same-source-ip:$attackerIp"
$labPw = Get-SiemEnvValue 'LAB_VICTIM_PASSWORD'

$tA = New-CheckUser 'check-incident' 'analyst'
$tV = New-CheckUser 'check-incident-lecteur' 'viewer'
$tAdm = New-CheckUser 'check-incident-admin' 'admin'
Write-Host '> comptes temporaires : check-incident (analyst), check-incident-lecteur (viewer), check-incident-admin (admin)'
try {
    Wait-SoarUser $tA
    $t0 = [DateTimeOffset]::UtcNow.AddSeconds(-5)

    # --- 1. Bruteforce réel -> un incident regroupé ---------------------------------
    Write-Host "> attaquant ($attackerIp) : bruteforce SSH avec hydra (8 mauvais mots de passe, puis le bon)"
    (@('123456', 'password', 'qwerty', 'letmein', 'admin', 'welcome', 'monkey', 'dragon', $labPw) -join "`n") + "`n" |
        docker compose exec -T attacker sh -c 'cat > /tmp/w.txt' 2>$null
    docker compose exec -T attacker sh -c "hydra -l alice -P /tmp/w.txt -t 1 -f -I ssh://victim-linux 2>&1 | grep -E 'completed'" 2>$null
    $inc = $null
    $deadline = (Get-Date).AddSeconds(120)
    do {
        Start-Sleep -Seconds 5
        $list = (Invoke-Api 'GET' '/api/incidents?limit=50' $tV).body
        $inc = @($list | Where-Object { $_.grouping_key -eq $key -and [DateTimeOffset]::Parse($_.last_alert_at) -ge $t0 })[0]
    } until (($inc -and $inc.alert_count -ge 2) -or (Get-Date) -gt $deadline)
    Test-Step 'Bruteforce : alertes regroupées automatiquement dans un incident' {
        if (-not $inc) { throw "aucun incident « $key » (silence de 15 min après un autre bruteforce ?)" }
        if ($inc.alert_count -lt 2) { throw "$($inc.alert_count) alerte(s) seulement dans l'incident" }
        $others = @($list | Where-Object { $_.grouping_key -eq $key -and $_.status -ne 'closed' -and $_.id -ne $inc.id -and [DateTimeOffset]::Parse($_.opened_at) -ge $t0 })
        if ($others) { throw "$($others.Count) autre(s) incident(s) ouvert(s) pour la même source" }
        $d = (Invoke-Api 'GET' "/api/incidents/$($inc.id)" $tV).body
        "« $($inc.title) » : $($inc.alert_count) alertes ($(($d.alerts.rule_name | Sort-Object -Unique) -join ' ; ')), sévérité $($inc.severity), créé par $($inc.created_by)"
    }
    if (-not $inc) { throw 'pas d''incident : arrêt' }
    $id = $inc.id

    # --- 2. Cycle de vie -------------------------------------------------------------
    Test-Step 'Rôles : un viewer lit, mais ne fait pas avancer l''incident' {
        $r = Invoke-Api 'POST' "/api/incidents/$id/transition" $tV @{ to = 'triage'; version = $inc.version }
        if ($r.code -ne 403) { throw "viewer : HTTP $($r.code)" }
        'viewer : 403'
    }
    Test-Step 'Transitions : interdite refusée, version contrôlée' {
        $bad = Invoke-Api 'POST' "/api/incidents/$id/transition" $tA @{ to = 'eradication'; version = $inc.version }
        if ($bad.code -ne 422) { throw "open -> eradication : HTTP $($bad.code)" }
        $ok = Invoke-Api 'POST' "/api/incidents/$id/transition" $tA @{ to = 'triage'; version = $inc.version }
        if ($ok.code -ne 200 -or $ok.body.status -ne 'triage' -or -not $ok.body.triaged_at) { throw "open -> triage : HTTP $($ok.code) $($ok.text)" }
        $stale = Invoke-Api 'POST' "/api/incidents/$id/transition" $tA @{ to = 'investigating'; version = $inc.version }
        if ($stale.code -ne 409) { throw "ancienne version : HTTP $($stale.code)" }
        $script:version = $ok.body.version
        "open -> eradication : 422 ; open -> triage : 200 (prise en charge horodatée) ; version périmée : 409"
    }
    Test-Step 'Travail : commentaire, tâche, preuve hachée' {
        $c = Invoke-Api 'POST' "/api/incidents/$id/comments" $tA @{ body = 'Bruteforce depuis l''attaquant du lab (vérification automatique).' }
        $t = Invoke-Api 'POST' "/api/incidents/$id/tasks" $tA @{ title = 'Vérifier le compte alice' }
        $done = Invoke-Api 'POST' "/api/incidents/$id/tasks/$($t.body.id)/done" $tA
        $bytes = [Text.Encoding]::UTF8.GetBytes("journal d'attaque $attackerIp`n")
        $sha = -join ([Security.Cryptography.SHA256]::Create().ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') })
        $e = Invoke-Api 'POST' "/api/incidents/$id/evidence" $tA @{ kind = 'file'; name = 'notes.txt'; content_base64 = [Convert]::ToBase64String($bytes) }
        if ($c.code -ne 201 -or $t.code -ne 201 -or $done.code -ne 204) { throw "commentaire $($c.code), tâche $($t.code), tâche faite $($done.code)" }
        if ($e.code -ne 201 -or $e.body.sha256 -ne $sha) { throw "preuve : HTTP $($e.code), empreinte $($e.body.sha256) (attendue $sha)" }
        $script:evidence = $e.body.id
        "commentaire, tâche faite, preuve notes.txt (SHA-256 $($sha.Substring(0, 12))…, calculée identique côté poste)"
    }
    Test-Step 'Clôture : motif obligatoire ; incident clos figé' {
        $no = Invoke-Api 'POST' "/api/incidents/$id/transition" $tA @{ to = 'closed'; version = $script:version }
        if ($no.code -ne 422) { throw "clôture sans motif : HTTP $($no.code)" }
        $yes = Invoke-Api 'POST' "/api/incidents/$id/transition" $tA @{ to = 'closed'; reason = 'vérification check_incidents.ps1'; version = $script:version }
        if ($yes.code -ne 200 -or -not $yes.body.closed_at) { throw "clôture : HTTP $($yes.code) $($yes.text)" }
        $d = (Invoke-Api 'GET' "/api/incidents/$id" $tV).body
        $att = Invoke-Api 'POST' "/api/incidents/$id/alerts/$($d.alerts[0].alert_id)/detach" $tA
        if ($att.code -ne 422) { throw "détacher après clôture : HTTP $($att.code)" }
        "sans motif : 422 ; avec motif : clos ; détacher une alerte ensuite : 422"
    }

    # --- 3. Rapport, preuve, indicateurs ---------------------------------------------
    Test-Step 'Rapport Markdown et téléchargement de la preuve' {
        $r = Invoke-Api 'GET' "/api/incidents/$id/report" $tV
        if ($r.code -ne 200 -or $r.text -notmatch '^# Rapport d''incident' -or $r.text -notmatch '## Alertes rattachées \((\d+)\)') { throw "rapport : HTTP $($r.code)" }
        $n = $Matches[1]
        $p = Invoke-Api 'GET' "/api/incidents/$id/evidence/$($script:evidence)" $tV
        $disp = "$($p.headers.ContentDisposition)"
        if ($p.code -ne 200 -or $disp -notmatch 'attachment') { throw "preuve : HTTP $($p.code), $disp" }
        "rapport : $($r.text.Length) caractères, $n alertes ; preuve servie en pièce jointe ($disp)"
    }
    Test-Step 'Indicateurs : MTTA et MTTR calculés' {
        $m = (Invoke-Api 'GET' '/api/incidents/metrics?days=1' $tV).body
        if ($null -eq $m.mtta_seconds -or $null -eq $m.mttr_seconds) { throw "indicateurs : $($m | ConvertTo-Json -Compress)" }
        "24 h : $($m.opened) ouvert(s), $($m.closed) clos ; MTTA $([math]::Round($m.mtta_seconds)) s, MTTR $([math]::Round($m.mttr_seconds)) s"
    }

    # --- 4. Ajout seul et audit ------------------------------------------------------
    Test-Step 'Timeline et preuves en ajout seul (compte du service)' {
        $env:PGPASSWORD = Get-SiemEnvValue 'PG_API_PASSWORD'
        try {
            $res = foreach ($sql in 'UPDATE evidence SET sha256 = repeat(''0'', 64)', 'DELETE FROM incident_event', 'DELETE FROM evidence') {
                $out = (docker compose exec -T -e PGPASSWORD postgres psql -h 127.0.0.1 -U siem_api -d siem -v ON_ERROR_STOP=1 -c $sql 2>&1) -join ' '
                if ($out -notmatch 'ajout seul|permission denied') { throw "« $sql » : $out" }
                "$($sql.Split(' ')[0..1] -join ' ') refusé"
            }
        } finally { Remove-Item env:PGPASSWORD -ErrorAction SilentlyContinue }
        $res -join ' ; '
    }
    Test-Step 'Journal d''audit : chaque étape tracée, chaîne intacte' {
        $acts = @(docker compose exec -T postgres psql -U postgres -d siem -At -c "SELECT action FROM audit_log WHERE object_type = 'incident' AND object_id = '$id'" 2>$null)
        foreach ($need in 'incident.create', 'incident.alert_attach', 'incident.transition', 'incident.comment', 'incident.task_done', 'incident.evidence_add') {
            if ($acts -notcontains $need) { throw "absent du journal : $need" }
        }
        $v = (Invoke-Api 'GET' '/api/audit/verify' $tAdm).body
        if (-not $v.intact) { throw 'chaîne rompue' }
        "$($acts.Count) enregistrement(s) pour l'incident ; chaîne intacte ($($v.records))"
    }
}
finally { Remove-CheckUsers }

Write-Host ''
Write-Host "Incidents : $Api (section Incidents)"
if ($fail -eq 0) { Write-Host 'Gestion des incidents (lot 7) : tout est OK' -ForegroundColor Green; exit 0 }
Write-Host "$fail vérification(s) en échec" -ForegroundColor Red; exit 1
