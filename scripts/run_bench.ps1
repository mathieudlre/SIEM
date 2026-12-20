# Lot 9 : exécution du protocole de docs/BENCHMARKS.md, résultats MESURÉS.
#  1. environnement (env.json) ;
#  2. qualité hors ligne : siemctl bench evaluate (graine fixe, reproductible) ;
#  3. charge réelle par paliers : siemctl bench load -> Vector -> NATS -> moteur ->
#     OpenSearch, avec des rafales de bruteforce étiquetées ; pour chaque palier :
#     perte, débit du moteur, retard du consommateur, latence de détection, rappel
#     des rafales, CPU et mémoire des conteneurs ;
#  4. REPORT.md dans benchmarks/results/<date>-<commit>/.
# Données synthétiques uniquement (hôtes BENCH-*, attaquants 203.0.113.x).
# Usage : ./scripts/run_bench.ps1 [-Rates 50,200,400] [-Duration 60]
param(
    [int[]]$Rates = @(50, 200, 400),
    [int]$Duration = 60,
    [int]$Seed = 42
)
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
. (Join-Path $PSScriptRoot 'lib\OpenSearch.ps1')

$cargo = if (Get-Command cargo -ErrorAction SilentlyContinue) { 'cargo' } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
Push-Location engine; & $cargo build -q --release -p siemctl 2>&1 | Out-Null; $siemctl = (Resolve-Path 'target\release\siemctl.exe').Path; Pop-Location
& (Join-Path $PSScriptRoot 'export_ca.ps1') | Out-Null
$commit = (git rev-parse --short HEAD).Trim()
$dirty = if (git status --porcelain) { '-modifie' } else { '' }
$stamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-dd')
$out = "benchmarks/results/$stamp-$commit$dirty"
New-Item -ItemType Directory -Force $out | Out-Null
Write-Host "> résultats : $out"

function Invoke-Prom([string]$q) {
    $r = Invoke-RestMethod ("http://localhost:9090/api/v1/query?query=" + [Uri]::EscapeDataString($q))
    if ($r.data.result) { [double]$r.data.result[0].value[1] } else { $null }
}
function Get-Percentile([double[]]$v, [double]$p) {
    if (-not $v -or $v.Count -eq 0) { return $null }
    $s = $v | Sort-Object
    $s[[math]::Min($s.Count - 1, [math]::Floor($p * ($s.Count - 1) + 0.5))]
}

# --- 1. Environnement ----------------------------------------------------------------------
$cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
$cs = Get-CimInstance Win32_ComputerSystem
$disk = (Get-PhysicalDisk | Select-Object -First 1).MediaType
$dinfo = docker info --format '{{json .}}' | ConvertFrom-Json
$limits = @{}
foreach ($c in 'siem-vector', 'siem-nats', 'siem-engine', 'siem-opensearch', 'siem-api') {
    $limits[$c] = [int64](docker inspect -f '{{.HostConfig.Memory}}' $c 2>$null)
}
$envDoc = [ordered]@{
    date = (Get-Date).ToUniversalTime().ToString('o'); commit = "$commit$dirty"
    docker = $dinfo.ServerVersion; compose = (docker compose version --short)
    cpu = $cpu.Name.Trim(); logical_cpus = $cpu.NumberOfLogicalProcessors
    host_ram_gb = [math]::Round($cs.TotalPhysicalMemory / 1GB, 1); docker_vm_ram_gb = [math]::Round($dinfo.MemTotal / 1GB, 1)
    docker_vm_cpus = $dinfo.NCPU; disk = "$disk"; mem_limits_bytes = $limits
    rules_loaded = (Invoke-Prom 'siem_rules_loaded'); seed = $Seed
}
$envDoc | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 "$out/env.json"

# --- 2. Qualité hors ligne -----------------------------------------------------------------
Write-Host '> évaluation hors ligne (jeu étiqueté + 5 000 événements bénins)'
Push-Location engine
$evalMd = (& $siemctl bench evaluate --repo .. --seed $Seed --benign 5000 --json "../$out/evaluation.json" 2>$null) -join "`n"
Pop-Location

# --- 3. Charge réelle par paliers ----------------------------------------------------------
$bruteforce = '16a133d2-dbfa-4fbf-bed4-6822d1da1862'
$rows = @()
foreach ($rate in $Rates) {
    $run = "$($stamp.Replace('-', ''))-r$rate-$commit"
    Write-Host "> palier $rate événements/s pendant $Duration s (passage $run)"
    $statsFile = "$out/docker_stats_r$rate.csv"
    'time,container,cpu_pct,mem_mib' | Out-File -Encoding utf8 $statsFile
    $sampler = Start-Job -ScriptBlock {
        param($file, $seconds)
        $end = (Get-Date).AddSeconds($seconds)
        while ((Get-Date) -lt $end) {
            $t = (Get-Date).ToUniversalTime().ToString('o')
            docker stats --no-stream --format '{{.Name}},{{.CPUPerc}},{{.MemUsage}}' siem-vector siem-nats siem-engine siem-opensearch 2>$null | ForEach-Object {
                $n, $c, $m = $_ -split ','
                $mem = ($m -split '/')[0].Trim()
                $mib = if ($mem -match '([\d.]+)GiB') { [double]$Matches[1] * 1024 } elseif ($mem -match '([\d.]+)MiB') { [double]$Matches[1] } else { 0 }
                "$t,$n,$($c.TrimEnd('%')),$mib" | Out-File -Append -Encoding utf8 $file
            }
            Start-Sleep -Seconds 4
        }
    } -ArgumentList (Resolve-Path $statsFile).Path, ($Duration + 10)
    $before = Invoke-Prom 'sum(siem_events_received_total{module="windows"})'
    $started = Get-Date
    Push-Location engine
    & $siemctl bench load --rate $rate --duration $Duration --seed $Seed --run $run --manifest "../$out/manifest_r$rate.json" | Out-Host
    Pop-Location
    $maxPending = 0
    for ($i = 0; $i -lt 9; $i++) {   # vidage : 45 s au plus
        $p = Invoke-Prom 'max(siem_consumer_pending)'
        if ($p -gt $maxPending) { $maxPending = $p }
        if ($p -eq 0 -and $i -ge 2) { break }
        Start-Sleep -Seconds 5
    }
    $elapsed = ((Get-Date) - $started).TotalSeconds
    $after = Invoke-Prom 'sum(siem_events_received_total{module="windows"})'
    Wait-Job $sampler | Out-Null; Remove-Job $sampler
    $null = Invoke-SiemOpenSearch POST '/siem-events-*,siem-alerts-*/_refresh'
    $m = Get-Content "$out/manifest_r$rate.json" -Raw | ConvertFrom-Json
    $cq = @{ query = @{ prefix = @{ 'host.name' = "BENCH-$run" } } } | ConvertTo-Json -Depth 5 -Compress
    $indexed = (Invoke-SiemOpenSearch POST '/siem-events-*/_count' $cq).Body.count
    $aq = @{ size = 500; _source = @('@timestamp', 'source.ip', 'siem.source_event.event.ingested'); query = @{ bool = @{ filter = @(
        @{ term = @{ 'rule.id' = $bruteforce } }, @{ prefix = @{ 'host.name' = "BENCH-$run" } }) } } } | ConvertTo-Json -Depth 8 -Compress
    $alerts = @((Invoke-SiemOpenSearch POST '/siem-alerts-*/_search' $aq).Body.hits.hits._source)
    # même horloge (VM Docker) : réception par Vector (event.ingested de l'événement déclencheur) -> détection (@timestamp de l'alerte)
    $lat = @($alerts | Where-Object { $_.siem.source_event.event.ingested } | ForEach-Object { [math]::Round(([DateTimeOffset]::Parse($_.'@timestamp') - [DateTimeOffset]::Parse($_.siem.source_event.event.ingested)).TotalSeconds, 3) })
    $detected = @($alerts.source.ip | Sort-Object -Unique).Count
    $stats = Import-Csv $statsFile
    $res = [ordered]@{
        rate = $rate; duration = $Duration; sent = $m.sent; http_errors = $m.http_errors; indexed = $indexed
        loss_pct = if ($m.sent) { [math]::Round(100 * (1 - $indexed / $m.sent), 3) } else { $null }
        engine_events = $after - $before
        engine_eps = [math]::Round(($after - $before) / $elapsed, 1)
        max_consumer_pending = $maxPending
        bursts = $m.bursts.Count; bursts_detected = $detected
        detection_latency_p50_s = Get-Percentile $lat 0.5; detection_latency_p95_s = Get-Percentile $lat 0.95
    }
    foreach ($c in 'siem-vector', 'siem-nats', 'siem-engine', 'siem-opensearch') {
        $s = @($stats | Where-Object container -eq $c)
        $res["${c}_cpu_avg_pct"] = if ($s) { [math]::Round(($s.cpu_pct | Measure-Object -Average).Average, 1) } else { $null }
        $res["${c}_mem_max_mib"] = if ($s) { [math]::Round(($s.mem_mib | ForEach-Object { [double]$_ } | Measure-Object -Maximum).Maximum, 0) } else { $null }
    }
    $rows += [pscustomobject]$res
    Write-Host ("  envoyés {0}, indexés {1}, perte {2} %, moteur {3} év./s, rafales {4}/{5} détectées, latence p95 {6} s" -f $res.sent, $res.indexed, $res.loss_pct, $res.engine_eps, $res.bursts_detected, $res.bursts, $res.detection_latency_p95_s)
}
$rows | ConvertTo-Json -Depth 4 | Out-File -Encoding utf8 "$out/load.json"

# --- 4. Rapport ----------------------------------------------------------------------------
$r = @()
$r += "# Résultats de mesure — $stamp, commit $commit$dirty"
$r += ''
$r += "Protocole : [docs/BENCHMARKS.md](../../../docs/BENCHMARKS.md). Données synthétiques uniquement. Graine : $Seed."
$r += ''
$r += '## Environnement'
$r += ''
$r += "| | |`n|---|---|"
$r += "| Processeur | $($envDoc.cpu) ($($envDoc.logical_cpus) cœurs logiques) |"
$r += "| RAM de l'hôte / de la VM Docker | $($envDoc.host_ram_gb) Go / $($envDoc.docker_vm_ram_gb) Go ($($envDoc.docker_vm_cpus) processeurs) |"
$r += "| Disque | $($envDoc.disk) |"
$r += "| Docker / Compose | $($envDoc.docker) / $($envDoc.compose) |"
$r += "| Règles chargées | $($envDoc.rules_loaded) |"
$r += ''
$r += '## Qualité de détection (hors ligne, reproductible)'
$r += ''
$r += $evalMd
$r += ''
$r += '## Charge réelle (Vector → NATS → moteur → OpenSearch)'
$r += ''
$r += '| Palier (év./s) | Envoyés | Indexés | Perte | Débit moteur (év./s) | Retard max du consommateur | Rafales détectées | Latence de détection p50 / p95 | CPU moyen moteur / Vector / OpenSearch | Mémoire max moteur / OpenSearch |'
$r += '|---|---|---|---|---|---|---|---|---|---|'
foreach ($x in $rows) {
    $r += "| $($x.rate) | $($x.sent) | $($x.indexed) | $($x.loss_pct) % | $($x.engine_eps) | $($x.max_consumer_pending) | $($x.bursts_detected) / $($x.bursts) | $($x.detection_latency_p50_s) s / $($x.detection_latency_p95_s) s | $($x.'siem-engine_cpu_avg_pct') % / $($x.'siem-vector_cpu_avg_pct') % / $($x.'siem-opensearch_cpu_avg_pct') % | $($x.'siem-engine_mem_max_mib') Mio / $($x.'siem-opensearch_mem_max_mib') Mio |"
}
$r += ''
$r += '## Lecture et limites'
$r += ''
$r += "- Un seul passage par palier ($Duration s), et non trois comme le prévoit le protocole complet : ce sont des **premiers résultats**, à répéter avant d'en tirer une tendance."
$r += '- Le débit du moteur inclut le préchauffage et le vidage ; « débit moteur » proche du palier = le moteur suit la charge. Le palier maximal soutenable n''est pas cherché ici.'
$r += '- La latence de détection est mesurée sur la même horloge (VM Docker) : `@timestamp` de l''alerte (heure de détection par le moteur) moins `event.ingested` de l''événement déclencheur (réception par Vector). Elle couvre Vector, NATS et le moteur (lots d''1 s au plus) ; elle n''inclut pas l''envoi depuis l''hôte. L''horloge de l''hôte Windows et celle de la VM diffèrent de quelques dizaines de millisecondes : `@timestamp` ne sert donc pas à cette mesure.'
$r += '- Jeu synthétique : la précision et le rappel servent à détecter des **régressions**, pas à promettre une performance sur des données réelles.'
$r -join "`n" | Out-File -Encoding utf8 "$out/REPORT.md"
Write-Host "Rapport : $out/REPORT.md" -ForegroundColor Green
