# Lot 13a : Grafana provisionné (profil « observability »).
#  1. Grafana en bonne santé, écoute sur 127.0.0.1 seulement ;
#  2. accès anonyme refusé (401) ;
#  3. source Prometheus provisionnée et joignable ;
#  4. tableau de bord « SIEM — vue d'exploitation » provisionné, non modifiable ;
#  5. chaque requête du tableau de bord est acceptée par Prometheus, via Grafana.
# Usage : ./scripts/check_observability.ps1   (après --profile observability up -d)
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
$Grafana = 'http://127.0.0.1:3000'
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}
$pw = (Get-Content .env | Where-Object { $_ -like 'GRAFANA_ADMIN_PASSWORD=*' } | Select-Object -First 1) -replace '^GRAFANA_ADMIN_PASSWORD=', ''
if (-not $pw) { Write-Host '[FAIL] GRAFANA_ADMIN_PASSWORD absent de .env (./scripts/init_env.ps1)' -ForegroundColor Red; exit 1 }
$auth = @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("admin:$pw")) }
function Invoke-Grafana($path, $method = 'GET', $body = $null, [switch]$Anonymous) {
    $p = @{ Uri = "$Grafana$path"; Method = $method; UseBasicParsing = $true; ErrorAction = 'Stop' }
    if (-not $Anonymous) { $p.Headers = $auth }
    if ($body) { $p.Body = ($body | ConvertTo-Json -Depth 10 -Compress); $p.ContentType = 'application/json' }
    try { $r = Invoke-WebRequest @p; $text = [Text.Encoding]::UTF8.GetString($r.RawContentStream.ToArray()); @{ code = [int]$r.StatusCode; body = ($text | ConvertFrom-Json) } }
    catch { @{ code = [int]$_.Exception.Response.StatusCode; body = $null } }
}

Test-Step 'Grafana en bonne santé, sur 127.0.0.1 seulement' {
    $s = docker inspect siem-grafana --format '{{.State.Health.Status}}' 2>$null
    if ($s -ne 'healthy') { throw "état « $s » (--profile observability up -d)" }
    $ports = docker port siem-grafana 2>$null
    if (@($ports | Where-Object { $_ -notmatch '127\.0\.0\.1:' }).Count) { throw "exposé hors de la boucle locale : $ports" }
    "healthy ; $ports"
}
Test-Step 'accès anonyme refusé' {
    $r = Invoke-Grafana '/api/search?query=' -Anonymous
    if ($r.code -ne 401) { throw "HTTP $($r.code)" }
    'HTTP 401'
}
Test-Step 'source Prometheus provisionnée et joignable' {
    $r = Invoke-Grafana '/api/datasources/uid/siem-prometheus/health'
    if ($r.code -ne 200 -or $r.body.status -ne 'OK') { throw "HTTP $($r.code) : $($r.body.message)" }
    $r.body.message
}
$dash = $null
Test-Step 'tableau de bord provisionné et non modifiable' {
    $r = Invoke-Grafana '/api/dashboards/uid/siem-overview'
    if ($r.code -ne 200) { throw "HTTP $($r.code)" }
    $script:dash = $r.body.dashboard
    if ($r.body.meta.provisioned -ne $true) { throw 'non provisionné' }
    if ($r.body.meta.canSave -and -not $r.body.meta.provisioned) { throw 'modifiable' }
    "« $($dash.title) », $(@($dash.panels).Count) panneaux, dossier « $($r.body.meta.folderTitle) »"
}
Test-Step 'requêtes du tableau de bord acceptées (via Grafana)' {
    if (-not $dash) { throw 'pas de tableau de bord' }
    $exprs = @($dash.panels | ForEach-Object { $_.targets } | ForEach-Object { $_.expr } | Where-Object { $_ })
    $now = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
    $withData = 0
    foreach ($e in $exprs) {
        $q = @{ queries = @(@{ refId = 'A'; datasource = @{ uid = 'siem-prometheus' }; expr = $e; instant = $true }); from = "$($now - 3600000)"; to = "$now" }
        $r = Invoke-Grafana '/api/ds/query' 'POST' $q
        if ($r.code -ne 200 -or $r.body.results.A.error) { throw "« $e » : HTTP $($r.code) $($r.body.results.A.error)" }
        if (@($r.body.results.A.frames | Where-Object { $_.data.values -and $_.data.values[0].Count }).Count) { $withData++ }
    }
    "$($exprs.Count) requêtes valides, $withData avec des données sur la dernière heure"
}

if ($fail) { Write-Host "$fail contrôle(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host 'Observabilité : tous les contrôles sont au vert' -ForegroundColor Green
