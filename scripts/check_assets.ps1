# Lot 13b : inventaire des actifs et rapport SOC, sur le lab.
#  1. siem-api a chargé l'inventaire (config/assets/assets.yml) ;
#  2. GET /api/assets : actifs, criticité et alertes ouvertes par actif ;
#  3. la priorité d'une alerte sur un actif inventorié porte sa criticité, et un
#     hôte absent est signalé « non inventorié » ;
#  4. rapport SOC en JSON et en Markdown (fichier joint), paramètres invalides
#     refusés (400), génération journalisée et audit intact.
# Comptes nominatifs TEMPORAIRES (supprimés à la fin).
# Usage : ./scripts/check_assets.ps1
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
$Api = 'http://localhost:9104'
Add-Type -AssemblyName System.Net.Http
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}
function Invoke-Api($method, $path, $token, [switch]$Raw) {
    $client = New-Object System.Net.Http.HttpClient
    $req = New-Object System.Net.Http.HttpRequestMessage ([System.Net.Http.HttpMethod]::new($method)), "$Api$path"
    if ($token) { $req.Headers.Authorization = New-Object System.Net.Http.Headers.AuthenticationHeaderValue 'Bearer', $token }
    $resp = $client.SendAsync($req).GetAwaiter().GetResult()
    $text = $resp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
    $ct = "$($resp.Content.Headers.ContentType)"; $cd = "$($resp.Content.Headers.ContentDisposition)"
    @{ code = [int]$resp.StatusCode; type = $ct; disposition = $cd; text = $text
       body = $(if (-not $Raw -and $text -and $ct -like 'application/json*') { $text | ConvertFrom-Json } else { $null }) }
}

$cargo = if (Get-Command cargo -ErrorAction SilentlyContinue) { 'cargo' } else { Join-Path $env:USERPROFILE '.cargo\bin\cargo.exe' }
Push-Location engine; & $cargo build -q --release -p siemctl 2>&1 | Out-Null; $siemctl = (Resolve-Path 'target\release\siemctl.exe').Path; Pop-Location
. (Join-Path $PSScriptRoot 'lib\SiemUsers.ps1')

try {
    $tV = New-CheckUser 'check-actifs-lecteur' 'viewer'
    Wait-SoarUser $tV $Api

    Test-Step 'inventaire chargé par siem-api' {
        $line = docker logs siem-api 2>&1 | Select-String 'actif\(s\) inventorié\(s\)' | Select-Object -Last 1
        if (-not $line) { throw 'aucune trace de chargement (ASSETS_FILE ?)' }
        ("$line" | ConvertFrom-Json).fields.message
    }
    Test-Step 'GET /api/assets (viewer)' {
        $r = Invoke-Api 'GET' '/api/assets' $tV
        if ($r.code -ne 200) { throw "HTTP $($r.code)" }
        $list = @($r.body.assets)
        if (-not $list.Count) { throw 'inventaire vide' }
        $items = ($list | ForEach-Object { "$($_.asset.name) ($($_.asset.criticality), × $($_.factor)) : $($_.open_alerts)" }) -join ' ; '
        "$items ; non inventoriées : $($r.body.open_alerts_uninventoried)"
    }
    Test-Step 'priorité pondérée par la criticité et expliquée' {
        $r = Invoke-Api 'GET' '/api/alerts/priority?limit=200' $tV
        if ($r.code -ne 200) { throw "HTTP $($r.code)" }
        $withAsset = @($r.body | Where-Object { $_.asset })
        $unknown = @($r.body | Where-Object { -not $_.asset -and $_.host_name })
        if (-not $withAsset.Count) { throw 'aucune alerte ouverte sur un actif inventorié' }
        $a = $withAsset[0]
        if ($a.priority_explain -notmatch 'criticité') { throw "explication sans criticité : $($a.priority_explain)" }
        if ($unknown.Count -and $unknown[0].priority_explain -notmatch 'non inventorié') { throw "hôte inconnu non signalé : $($unknown[0].priority_explain)" }
        "$($withAsset.Count) alerte(s) sur actif inventorié, $($unknown.Count) sur hôte inconnu ; ex. : $($a.priority_explain)"
    }
    Test-Step 'rapport SOC (JSON)' {
        $r = Invoke-Api 'GET' '/api/reports/soc?days=7' $tV
        if ($r.code -ne 200) { throw "HTTP $($r.code)" }
        $s = @($r.body.sections)
        if ($s.Count -ne 5) { throw "sections : $($s -join ',')" }
        "$($r.body.report.alerts.total) alerte(s) en 7 jours ; incidents ouverts : $($r.body.report.incidents.opened) ; analyses IA : $(@($r.body.report.ai.analyses).Count) groupe(s)"
    }
    Test-Step 'rapport SOC (Markdown, fichier joint)' {
        $r = Invoke-Api 'GET' '/api/reports/soc?days=30&sections=alerts,assets&format=markdown' $tV -Raw
        if ($r.code -ne 200) { throw "HTTP $($r.code)" }
        if ($r.type -notlike 'text/markdown*' -or $r.disposition -notmatch 'attachment') { throw "type « $($r.type) », disposition « $($r.disposition) »" }
        if ($r.text -notmatch '^# Rapport SOC — 30 derniers jours' -or $r.text -match '## Incidents') { throw 'titre ou sections inattendus' }
        "$(($r.text -split "`n").Count) lignes ; $($r.disposition)"
    }
    Test-Step 'paramètres invalides refusés' {
        $codes = foreach ($q in 'days=0', 'days=365', 'sections=audit', 'format=pdf') { (Invoke-Api 'GET' "/api/reports/soc?$q" $tV).code }
        if (@($codes | Where-Object { $_ -ne 400 }).Count) { throw "codes : $($codes -join ', ')" }
        "HTTP $($codes -join ', ')"
    }
    Test-Step 'génération journalisée et audit intact' {
        $tAdm = New-CheckUser 'check-actifs-admin' 'admin'
        Wait-SoarUser $tAdm $Api
        $n = docker exec siem-postgres psql -U postgres -d siem -tAc "SELECT count(*) FROM audit_log WHERE action = 'report.generate' AND actor = 'check-actifs-lecteur'" 2>$null
        if ([int]"$n".Trim() -lt 2) { throw "$n génération(s) journalisée(s)" }
        $v = (Invoke-Api 'GET' '/api/audit/verify' $tAdm).body
        if (-not $v.intact) { throw "chaîne rompue : $($v.first_break)" }
        "$("$n".Trim()) génération(s) journalisée(s) ; audit : $($v.records) entrées, intact"
    }
}
finally { Remove-CheckUsers }

if ($fail) { Write-Host "$fail contrôle(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host 'Actifs et rapport SOC : tous les contrôles sont au vert' -ForegroundColor Green
