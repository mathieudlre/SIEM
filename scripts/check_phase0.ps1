# Vérifie que le socle de la phase 0 est opérationnel.
# Usage : ./scripts/check_phase0.ps1   (depuis la racine du dépôt)
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

$pw = (Get-Content .env | Where-Object { $_ -match '^OPENSEARCH_ADMIN_PASSWORD=' }) -replace '^OPENSEARCH_ADMIN_PASSWORD=', ''
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}

Test-Step 'Conteneurs healthy' {
    $states = docker compose ps --format '{{.Service}}={{.Health}}'
    $bad = $states | Where-Object { $_ -notmatch '=healthy$' }
    if ($bad -or -not $states) { throw "pas healthy : $($bad -join ', ')" }
    $states -join ', '
}
Test-Step 'Cluster OpenSearch' {
    $h = docker compose exec -T opensearch curl -sk -u "admin:$pw" https://localhost:9200/_cluster/health | ConvertFrom-Json
    if ($h.status -notin 'green','yellow') { throw "status=$($h.status)" }
    "status=$($h.status), nodes=$($h.number_of_nodes)"
}
Test-Step 'Version OpenSearch' {
    (docker compose exec -T opensearch curl -sk -u "admin:$pw" https://localhost:9200 | ConvertFrom-Json).version.number
}
Test-Step 'Dashboards /api/status' {
    $s = Invoke-RestMethod -Uri http://localhost:5601/api/status -Headers @{ Authorization = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("admin:$pw")) }
    $s.status.overall.state
}
Test-Step 'NATS JetStream' {
    $j = Invoke-RestMethod -Uri http://localhost:8222/jsz
    "jetstream actif, max_storage=$([math]::Round($j.config.max_storage/1GB,1)) Go"
}
Test-Step 'Ports liés à 127.0.0.1 uniquement' {
    $ports = docker compose ps --format '{{.Ports}}'
    if ($ports -match '0\.0\.0\.0:') { throw "port exposé sur toutes les interfaces : $ports" }
    'aucun port public'
}
Test-Step 'Budget mémoire' {
    (docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' siem-opensearch siem-dashboards siem-nats) -join ' | '
}

if ($fail) { Write-Host "`n$fail vérification(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host "`nPhase 0 : tout est OK" -ForegroundColor Green
