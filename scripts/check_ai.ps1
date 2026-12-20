# Lot 11 : UEBA (siem-ai), de bout en bout sur le lab, profil Compose « ai ».
#  1. une anomalie synthétique (compte « ueba-test ») publiée par siem-ai devient
#     une alerte « low » de la règle Sigma ueba_behavior_anomaly, avec son
#     explication (siem.ueba : score, seuil, contributions) ;
#  2. moindre privilège de siem-ai, vérifié DEPUIS son conteneur :
#     - OpenSearch : lecture des événements oui, écriture non, alertes illisibles ;
#     - NATS : events.ueba seulement (pas d'alerte forgée, pas d'API JetStream) ;
#     - réseau : aucune sortie vers Internet.
# Usage : ./scripts/check_ai.ps1   (docker compose --profile ai up -d)
$ErrorActionPreference = 'Continue'
Set-Location (Join-Path $PSScriptRoot '..')
. (Join-Path $PSScriptRoot 'lib\OpenSearch.ps1')
$fail = 0
function Test-Step($name, [scriptblock]$check) {
    try { $r = & $check; Write-Host "[OK]   $name : $r" -ForegroundColor Green }
    catch { Write-Host "[FAIL] $name : $($_.Exception.Message)" -ForegroundColor Red; $script:fail++ }
}
$ruleId = '94fc0ba3-bdba-4353-b227-b089eb3cd927'   # ueba_behavior_anomaly

Test-Step 'siem-ai démarré et sain' {
    $s = docker inspect siem-ai --format '{{.State.Health.Status}}' 2>$null
    if ($s -ne 'healthy') { throw "état « $s » (docker compose --profile ai up -d)" }
    'healthy'
}

Test-Step 'anomalie synthétique -> alerte UEBA' {
    $since = [DateTimeOffset]::UtcNow.AddSeconds(-5)
    $out = docker exec siem-ai python -m siem_ai publish-test 2>&1 | Select-Object -Last 1
    if ($LASTEXITCODE -ne 0) { throw "publish-test : $out" }
    $msgId = "$out".Trim()
    # siem.source_event n'est pas indexé champ par champ : filtre sur l'empreinte ici
    $q = @{ size = 20; query = @{ bool = @{ filter = @(
        @{ range = @{ '@timestamp' = @{ gte = $since.UtcDateTime.ToString('o') } } },
        @{ term = @{ 'rule.id' = $ruleId } }) } } } | ConvertTo-Json -Depth 8 -Compress
    $deadline = (Get-Date).AddSeconds(60)
    do {
        $hits = @((Invoke-SiemOpenSearch POST '/siem-alerts-*/_search' $q).Body.hits.hits |
            Where-Object { $_._source.siem.source_event.event.hash -eq $msgId })
        if ($hits) { break }; Start-Sleep -Seconds 3
    } while ((Get-Date) -lt $deadline)
    if (-not $hits) { throw "aucune alerte en 60 s pour l'empreinte $msgId" }
    $a = $hits[0]._source
    if ($a.siem.level -ne 'low') { throw "niveau $($a.siem.level), attendu low" }
    $u = $a.siem.source_event.siem.ueba
    if (-not $u.contributions -or $u.score -le $u.threshold) { throw 'explication absente ou score sous le seuil' }
    $top = ($u.contributions.PSObject.Properties | Sort-Object Value -Descending | Select-Object -First 1).Name
    "1 alerte low pour $($a.user.name), score $($u.score) > seuil $([math]::Round($u.threshold, 2)), dimension principale « $top »"
}

# Contrôles exécutés DANS le conteneur siem-ai, avec SES secrets et SON réseau
$probe = @'
import asyncio, json, os, socket, ssl
import httpx, nats

out = {}
pw = open("/run/secrets/opensearch_ai_password").read().strip()
os_ = httpx.Client(base_url="https://opensearch:9200", auth=("siem-ai", pw), verify="/etc/siem/ca/ca.crt", timeout=10)
out["os_read_events"] = os_.post("/siem-events-*/_search", json={"size": 0}).status_code
out["os_write_events"] = os_.post("/siem-events-ueba-probe/_doc", json={"x": 1}).status_code
out["os_read_alerts"] = os_.post("/siem-alerts-*/_search", json={"size": 0}).status_code

async def bus():
    errors = []
    async def on_error(e):
        errors.append(str(e))
    tls = ssl.create_default_context(cafile="/etc/siem/tls/ca.crt")
    tls.load_cert_chain("/etc/siem/tls/client.crt", "/etc/siem/tls/client.key")
    nc = await nats.connect("tls://nats:4222", user="ai", password=open("/run/secrets/nats_ai_password").read().strip(),
                            tls=tls, error_cb=on_error, allow_reconnect=False)
    await nc.publish("alerts.forged", b"{}")
    # Stream INEXISTANT : même autorisé, rien ne serait supprimé
    await nc.publish("$JS.API.STREAM.DELETE.UEBA_PROBE_NOPE", b"")
    await nc.flush(); await asyncio.sleep(1.5)
    await nc.close()
    return errors
errs = asyncio.run(bus())
out["nats_alert_denied"] = any("alerts.forged" in e.lower() for e in errs)
out["nats_jsapi_denied"] = any("stream.delete" in e.lower() for e in errs)   # sujet en minuscules dans le message

def egress(host, port):
    try:
        socket.create_connection((host, port), timeout=3).close(); return "ouvert"
    except OSError as e:
        return type(e).__name__
out["egress_ip"] = egress("1.1.1.1", 443)
try:
    socket.getaddrinfo("example.com", 443); out["egress_dns"] = "résolu"
except OSError as e:
    out["egress_dns"] = type(e).__name__
print(json.dumps(out))
'@
$res = $null
Test-Step 'sonde de moindre privilège exécutée' {
    $raw = $probe | docker exec -i siem-ai python - 2>&1 | Select-Object -Last 1
    $script:res = "$raw" | ConvertFrom-Json
    if (-not $script:res) { throw "sortie illisible : $raw" }
    'OK'
}
if ($res) {
    Test-Step 'OpenSearch : lecture des événements' { if ($res.os_read_events -ne 200) { throw "HTTP $($res.os_read_events)" }; 'HTTP 200' }
    Test-Step 'OpenSearch : écriture refusée' { if ($res.os_write_events -ne 403) { throw "HTTP $($res.os_write_events), attendu 403" }; 'HTTP 403' }
    Test-Step 'OpenSearch : alertes illisibles' { if ($res.os_read_alerts -ne 403) { throw "HTTP $($res.os_read_alerts), attendu 403" }; 'HTTP 403' }
    Test-Step 'NATS : alerte forgée refusée' { if (-not $res.nats_alert_denied) { throw 'publication sur alerts.forged acceptée' }; 'permissions violation' }
    Test-Step 'NATS : API JetStream refusée' { if (-not $res.nats_jsapi_denied) { throw 'publication sur $JS.API acceptée' }; 'permissions violation' }
    Test-Step 'réseau : aucune sortie vers Internet' {
        if ($res.egress_ip -eq 'ouvert' -or $res.egress_dns -eq 'résolu') { throw "IP : $($res.egress_ip), DNS : $($res.egress_dns)" }
        "IP : $($res.egress_ip), DNS : $($res.egress_dns)"
    }
}

if ($fail) { Write-Host "$fail contrôle(s) en échec" -ForegroundColor Red; exit 1 }
Write-Host 'UEBA : tous les contrôles sont au vert' -ForegroundColor Green
