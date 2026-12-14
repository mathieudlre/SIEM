# Génère dashboards/saved-objects/siem-dashboards.ndjson (« dashboards as code »).
#
# Dans les objets sauvegardés d'OpenSearch Dashboards, la configuration de chaque
# visualisation (visState) est du JSON SÉRIALISÉ DANS une chaîne JSON : illisible
# et fragile à la main. On décrit donc ici les visualisations sous forme lisible,
# puis on génère le NDJSON. Les deux fichiers sont versionnés.
#
# Usage : ./dashboards/build_dashboards.ps1   (puis : docker compose run --rm dashboards-init)
$ErrorActionPreference = 'Stop'
$out = Join-Path $PSScriptRoot 'saved-objects\siem-dashboards.ndjson'
$objects = New-Object System.Collections.Generic.List[string]
function J($o) { $o | ConvertTo-Json -Depth 40 -Compress }

# ------------------------------------------------------------- briques communes
function Agg-Count($id = '1', $label = $null) { [ordered]@{ id = $id; enabled = $true; type = 'count'; schema = 'metric'; params = [ordered]@{ customLabel = $label } } }
function Agg-Metric($id, $type, $field, $label) { [ordered]@{ id = $id; enabled = $true; type = $type; schema = 'metric'; params = [ordered]@{ field = $field; customLabel = $label } } }
function Agg-Date($id = '2') {
    [ordered]@{ id = $id; enabled = $true; type = 'date_histogram'; schema = 'segment'
        params = [ordered]@{ field = '@timestamp'; useNormalizedOpenSearchInterval = $true; scaleMetricValues = $false; interval = 'auto'; drop_partials = $false; min_doc_count = 1; extended_bounds = @{} } }
}
function Agg-Terms($id, $field, $schema, $size = 10, $orderBy = '1', $label = $null) {
    [ordered]@{ id = $id; enabled = $true; type = 'terms'; schema = $schema
        params = [ordered]@{ field = $field; orderBy = $orderBy; order = 'desc'; size = $size; otherBucket = $false; otherBucketLabel = 'Autres'; missingBucket = $false; missingBucketLabel = 'Absent'; customLabel = $label } }
}
function Xy-Params($chart, $mode, $yTitle) {
    [ordered]@{
        type = $chart; grid = @{ categoryLines = $false }
        categoryAxes = @([ordered]@{ id = 'CategoryAxis-1'; type = 'category'; position = 'bottom'; show = $true; style = @{}; scale = @{ type = 'linear' }; labels = [ordered]@{ show = $true; filter = $true; truncate = 100 }; title = @{} })
        valueAxes = @([ordered]@{ id = 'ValueAxis-1'; name = 'LeftAxis-1'; type = 'value'; position = 'left'; show = $true; style = @{}; scale = [ordered]@{ type = 'linear'; mode = 'normal' }; labels = [ordered]@{ show = $true; rotate = 0; filter = $false; truncate = 100 }; title = @{ text = $yTitle } })
        seriesParams = @([ordered]@{ show = $true; type = $chart; mode = $mode; data = [ordered]@{ label = $yTitle; id = '1' }; valueAxis = 'ValueAxis-1'; drawLinesBetweenPoints = $true; lineWidth = 2; interpolate = 'linear'; showCircles = $true })
        addTooltip = $true; addLegend = $true; legendPosition = 'right'; times = @(); addTimeMarker = $false
        labels = @{ show = $false }; thresholdLine = [ordered]@{ show = $false; value = 10; width = 1; style = 'full'; color = '#E7664C' }
    }
}
$metricParams = [ordered]@{ addTooltip = $true; addLegend = $false; type = 'metric'
    metric = [ordered]@{ percentageMode = $false; useRanges = $false; colorSchema = 'Green to Red'; metricColorMode = 'None'; colorsRange = @(@{ from = 0; to = 10000 }); labels = @{ show = $true }; invertColors = $false
        style = [ordered]@{ bgFill = '#000'; bgColor = $false; labelColor = $false; subText = ''; fontSize = 48 } } }
$tableParams = [ordered]@{ perPage = 10; showPartialRows = $false; showMetricsAtAllLevels = $false; showTotal = $false; totalFunc = 'sum'; percentageCol = '' }
$pieParams = [ordered]@{ type = 'pie'; addTooltip = $true; addLegend = $true; legendPosition = 'right'; isDonut = $true; labels = [ordered]@{ show = $false; values = $true; last_level = $true; truncate = 100 } }

function Search-Source($query = '') {
    J ([ordered]@{ query = [ordered]@{ query = $query; language = 'kuery' }; filter = @(); indexRefName = 'kibanaSavedObjectMeta.searchSourceJSON.index' })
}
function Add-Viz($id, $title, $index, $type, $params, $aggs, $description = '', $query = '') {
    $visState = J ([ordered]@{ title = $title; type = $type; params = $params; aggs = @($aggs) })
    $objects.Add((J ([ordered]@{
        id = $id; type = 'visualization'
        attributes = [ordered]@{ title = $title; visState = $visState; uiStateJSON = '{}'; description = $description; version = 1
            kibanaSavedObjectMeta = [ordered]@{ searchSourceJSON = (Search-Source $query) } }
        references = @([ordered]@{ name = 'kibanaSavedObjectMeta.searchSourceJSON.index'; type = 'index-pattern'; id = $index })
    })))
}
function Add-Markdown($id, $title, $markdown) {
    $visState = J ([ordered]@{ title = $title; type = 'markdown'; params = [ordered]@{ fontSize = 12; openLinksInNewTab = $true; markdown = $markdown }; aggs = @() })
    $objects.Add((J ([ordered]@{ id = $id; type = 'visualization'
        attributes = [ordered]@{ title = $title; visState = $visState; uiStateJSON = '{}'; description = ''; version = 1
            kibanaSavedObjectMeta = [ordered]@{ searchSourceJSON = (J ([ordered]@{ query = [ordered]@{ query = ''; language = 'kuery' }; filter = @() })) } }
        references = @() })))
}
function Add-Vega($id, $title, $spec) {
    $visState = J ([ordered]@{ title = $title; type = 'vega'; params = [ordered]@{ spec = $spec }; aggs = @() })
    $objects.Add((J ([ordered]@{ id = $id; type = 'visualization'
        attributes = [ordered]@{ title = $title; visState = $visState; uiStateJSON = '{}'; description = ''; version = 1
            kibanaSavedObjectMeta = [ordered]@{ searchSourceJSON = (J ([ordered]@{ query = [ordered]@{ query = ''; language = 'kuery' }; filter = @() })) } }
        references = @() })))
}
# Dashboard : $panels = liste de @(id, type, x, y, w, h)
# $query : requête KQL appliquée à TOUS les panneaux du dashboard (Vega compris, via %context%)
function Add-Dashboard($id, $title, $description, $panels, $query = '') {
    $pj = @(); $refs = @(); $i = 0
    foreach ($p in $panels) {
        $i++
        $pj += [ordered]@{ panelIndex = "$i"; gridData = [ordered]@{ x = $p[2]; y = $p[3]; w = $p[4]; h = $p[5]; i = "$i" }; version = '3.10.0'; panelRefName = "panel_$($i - 1)"; embeddableConfig = @{} }
        $refs += [ordered]@{ name = "panel_$($i - 1)"; type = $p[1]; id = $p[0] }
    }
    $objects.Add((J ([ordered]@{ id = $id; type = 'dashboard'
        attributes = [ordered]@{ title = $title; description = $description; panelsJSON = (J $pj); optionsJSON = '{"hidePanelTitles":false,"useMargins":true}'
            version = 1; timeRestore = $true; timeFrom = 'now-24h'; timeTo = 'now'; refreshInterval = [ordered]@{ pause = $false; value = 30000 }
            kibanaSavedObjectMeta = [ordered]@{ searchSourceJSON = (J ([ordered]@{ query = [ordered]@{ query = $query; language = 'kuery' }; filter = @() })) } }
        references = $refs })))
}

# --------------------------------------------------------------- index patterns
foreach ($ip in @(@('siem-events', 'siem-events-*'), @('siem-alerts', 'siem-alerts-*'), @('siem-health', 'siem-health-*'))) {
    $objects.Add((J ([ordered]@{ id = $ip[0]; type = 'index-pattern'; attributes = [ordered]@{ title = $ip[1]; timeFieldName = '@timestamp' }; references = @() })))
}

# ================================================================ Vue d'ensemble
Add-Viz 'siem-v-alert-count' 'Alertes' 'siem-alerts' 'metric' $metricParams @((Agg-Count '1' 'Alertes'))
Add-Viz 'siem-v-event-count' 'Événements collectés' 'siem-events' 'metric' $metricParams @((Agg-Count '1' 'Événements'))
Add-Viz 'siem-v-max-risk' 'Risque maximal' 'siem-alerts' 'metric' $metricParams @((Agg-Metric '1' 'max' 'event.risk_score' 'Risque max (/100)'))
Add-Viz 'siem-v-alerts-over-time' 'Alertes dans le temps, par niveau' 'siem-alerts' 'histogram' (Xy-Params 'histogram' 'stacked' 'Alertes') @((Agg-Count), (Agg-Date '2'), (Agg-Terms '3' 'siem.level' 'group' 5))
Add-Viz 'siem-v-events-by-module' 'Événements par source (module)' 'siem-events' 'line' (Xy-Params 'line' 'normal' 'Événements') @((Agg-Count), (Agg-Date '2'), (Agg-Terms '3' 'event.module' 'group' 12))
Add-Viz 'siem-v-alerts-by-rule' 'Alertes par règle' 'siem-alerts' 'table' $tableParams @((Agg-Count '1' 'Alertes'), (Agg-Metric '3' 'max' 'event.risk_score' 'Risque max'), (Agg-Terms '2' 'rule.name' 'bucket' 20 '1' 'Règle'))
Add-Viz 'siem-v-alerts-by-level' 'Alertes par niveau' 'siem-alerts' 'pie' $pieParams @((Agg-Count), (Agg-Terms '2' 'siem.level' 'segment' 5))
$objects.Add((J ([ordered]@{ id = 'siem-s-latest-alerts'; type = 'search'
    attributes = [ordered]@{ title = 'Dernières alertes'; description = ''; hits = 0; version = 1
        columns = @('siem.level', 'event.risk_score', 'rule.name', 'message'); sort = @(, @('@timestamp', 'desc'))
        kibanaSavedObjectMeta = [ordered]@{ searchSourceJSON = (Search-Source '') } }
    references = @([ordered]@{ name = 'kibanaSavedObjectMeta.searchSourceJSON.index'; type = 'index-pattern'; id = 'siem-alerts' }) })))
Add-Dashboard 'siem-overview' 'SIEM — Vue d''ensemble' 'Alertes, événements et règles déclenchées' @(
    @('siem-v-alert-count', 'visualization', 0, 0, 12, 7), @('siem-v-event-count', 'visualization', 12, 0, 12, 7), @('siem-v-max-risk', 'visualization', 24, 0, 12, 7), @('siem-v-alerts-by-level', 'visualization', 36, 0, 12, 7),
    @('siem-v-alerts-over-time', 'visualization', 0, 7, 24, 13), @('siem-v-events-by-module', 'visualization', 24, 7, 24, 13),
    @('siem-v-alerts-by-rule', 'visualization', 0, 20, 20, 16), @('siem-s-latest-alerts', 'search', 20, 20, 28, 16))

# ================================================================== Carte ATT&CK
# Vega-Lite : interroge directement siem-alerts-* (%context% = filtres et période du dashboard)
$heatmap = @'
{
  $schema: https://vega.github.io/schema/vega-lite/v5.json
  title: Alertes par tactique et technique MITRE ATT&CK
  data: {
    url: {
      %context%: true
      %timefield%: @timestamp
      index: siem-alerts-*
      body: {
        size: 0
        aggs: {
          tactic: {
            terms: {field: "threat.tactic.name", size: 20}
            aggs: {technique: {terms: {field: "threat.technique.id", size: 40}}}
          }
        }
      }
    }
    format: {property: "aggregations.tactic.buckets"}
  }
  transform: [
    {flatten: ["technique.buckets"], as: ["t"]}
    {calculate: "datum.key", as: "Tactique"}
    {calculate: "datum.t.key", as: "Technique"}
    {calculate: "datum.t.doc_count", as: "Alertes"}
  ]
  encoding: {
    x: {
      field: Tactique, type: nominal, axis: {labelAngle: -25, title: null}
      sort: ["Reconnaissance", "Resource Development", "Initial Access", "Execution", "Persistence", "Privilege Escalation", "Stealth", "Defense Impairment", "Credential Access", "Discovery", "Lateral Movement", "Collection", "Command and Control", "Exfiltration", "Impact"]
    }
    y: {field: Technique, type: nominal, axis: {title: null}}
  }
  layer: [
    {mark: {type: rect, tooltip: true}, encoding: {color: {field: Alertes, type: quantitative, scale: {scheme: reds}, title: Alertes}}}
    {mark: {type: text, fontSize: 11}, encoding: {text: {field: Alertes, type: quantitative}, color: {value: black}}}
  ]
}
'@
Add-Vega 'siem-v-attack-heatmap' 'Carte ATT&CK (tactique × technique)' ($heatmap -replace "`r`n", "`n")
Add-Viz 'siem-v-attack-table' 'Techniques ATT&CK détectées' 'siem-alerts' 'table' $tableParams @((Agg-Count '1' 'Alertes'), (Agg-Terms '2' 'threat.tactic.name' 'bucket' 15 '1' 'Tactique'), (Agg-Terms '3' 'threat.technique.name' 'bucket' 30 '1' 'Technique'))
Add-Viz 'siem-v-tactics-pie' 'Répartition par tactique' 'siem-alerts' 'pie' $pieParams @((Agg-Count), (Agg-Terms '2' 'threat.tactic.name' 'segment' 15))
# Seules les alertes ENRICHIES (phase 4+) ont un identifiant de tactique officiel : les plus
# anciennes ne portent que les noms courts des tags (« credential-access »), d'où des doublons.
Add-Dashboard 'siem-attack-map' 'SIEM — Carte ATT&CK' 'Couverture des tactiques et techniques MITRE ATT&CK (v20) par les alertes enrichies' @(
    @('siem-v-attack-heatmap', 'visualization', 0, 0, 48, 22), @('siem-v-attack-table', 'visualization', 0, 22, 30, 16), @('siem-v-tactics-pie', 'visualization', 30, 22, 18, 16)) 'threat.tactic.id:*'

# ============================================================= Entités à risque
$riskAggs = { param($field, $label) @((Agg-Metric '1' 'sum' 'event.risk_score' 'Risque cumulé'), (Agg-Count '3' 'Alertes'), (Agg-Metric '4' 'max' 'event.risk_score' 'Risque max'), (Agg-Terms '2' $field 'bucket' 15 '1' $label)) }
Add-Viz 'siem-v-top-ips' 'IP sources les plus à risque' 'siem-alerts' 'table' $tableParams (& $riskAggs 'source.ip' 'IP source')
Add-Viz 'siem-v-top-users' 'Utilisateurs les plus à risque' 'siem-alerts' 'table' $tableParams (& $riskAggs 'user.name' 'Utilisateur')
Add-Viz 'siem-v-top-hosts' 'Hôtes les plus à risque' 'siem-alerts' 'table' $tableParams (& $riskAggs 'host.name' 'Hôte')
Add-Viz 'siem-v-risk-over-time' 'Risque cumulé dans le temps, par niveau' 'siem-alerts' 'histogram' (Xy-Params 'histogram' 'stacked' 'Risque cumulé') @((Agg-Metric '1' 'sum' 'event.risk_score' 'Risque cumulé'), (Agg-Date '2'), (Agg-Terms '3' 'siem.level' 'group' 5))
Add-Dashboard 'siem-risk' 'SIEM — Entités à risque' 'Classement des IP, utilisateurs et hôtes par risque cumulé (somme de event.risk_score)' @(
    @('siem-v-top-ips', 'visualization', 0, 0, 16, 16), @('siem-v-top-users', 'visualization', 16, 0, 16, 16), @('siem-v-top-hosts', 'visualization', 32, 0, 16, 16),
    @('siem-v-risk-over-time', 'visualization', 0, 16, 48, 14))

# ========================================================== Santé de la pipeline
Add-Viz 'siem-v-last-event-by-source' 'Dernier événement reçu, par source' 'siem-events' 'table' $tableParams @((Agg-Metric '1' 'max' '@timestamp' 'Dernier événement'), (Agg-Count '3' 'Événements'), (Agg-Terms '2' 'event.dataset' 'bucket' 30 '1' 'Source (dataset)')) 'Une source dont le dernier événement est ancien s''est peut-être tue : vérifier sa chaîne de collecte.'
Add-Viz 'siem-v-engine-eps' 'Débit du moteur (événements par seconde)' 'siem-health' 'line' (Xy-Params 'line' 'normal' 'Événements/s') @((Agg-Metric '1' 'max' 'siem.health.events_per_s' 'Événements/s'), (Agg-Date '2'))
Add-Viz 'siem-v-engine-lag' 'Retard de consommation NATS (messages en attente)' 'siem-health' 'line' (Xy-Params 'line' 'normal' 'Messages en attente') @((Agg-Metric '1' 'max' 'siem.health.consumer_pending' 'En attente'), (Agg-Date '2'))
Add-Viz 'siem-v-corr-groups' 'Groupes de corrélation en mémoire' 'siem-health' 'line' (Xy-Params 'line' 'normal' 'Groupes') @((Agg-Metric '1' 'max' 'siem.health.correlation_groups' 'Groupes'), (Agg-Date '2'))
Add-Markdown 'siem-v-health-help' 'Lire ce tableau de bord' @'
**Une source qui se tait est une alerte.** Le tableau « Dernier événement reçu » montre, pour chaque source, l'heure de son dernier événement : une source continue (system.auth, suricata.eve, firewall.nftables) dont l'heure ne bouge plus a un problème de collecte.

**Retard de consommation** : messages en attente dans NATS que le moteur n'a pas encore traités. Il doit rester proche de 0 ; s'il grimpe, le moteur ne suit plus.

Métriques détaillées : [Prometheus](http://localhost:9090) · [métriques du moteur](http://localhost:9100/metrics) · [notifications](http://localhost:9101/metrics) · [emails (Mailpit)](http://localhost:8025)
'@
Add-Dashboard 'siem-health' 'SIEM — Santé de la pipeline' 'Collecte, débit, retard et état du moteur' @(
    @('siem-v-last-event-by-source', 'visualization', 0, 0, 24, 18), @('siem-v-health-help', 'visualization', 24, 0, 24, 18),
    @('siem-v-events-by-module', 'visualization', 0, 18, 24, 13), @('siem-v-engine-eps', 'visualization', 24, 18, 24, 13),
    @('siem-v-engine-lag', 'visualization', 0, 31, 24, 13), @('siem-v-corr-groups', 'visualization', 24, 31, 24, 13))

[IO.File]::WriteAllText($out, ($objects -join "`n") + "`n", (New-Object Text.UTF8Encoding $false))
Write-Host "$($objects.Count) objets -> $out"
