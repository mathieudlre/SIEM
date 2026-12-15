# Accès à l'API OpenSearch du lab avec le compte admin, pour les scripts d'exploitation
# (sauvegarde, restauration). À charger avec : . "$PSScriptRoot\lib\OpenSearch.ps1"
#
# La requête part DE L'INTÉRIEUR du conteneur opensearch (curl, certificat vérifié par
# la CA du lab). Identifiants (1re ligne) et corps JSON (la suite) passent par l'entrée
# standard : jamais en argument (visible dans la liste des processus), et Windows
# PowerShell 5.1 retire les guillemets des arguments passés aux programmes natifs.

function Get-SiemEnvValue([string]$Name) {
    $line = Get-Content (Join-Path $PSScriptRoot '..\..\.env') | Where-Object { $_ -match "^$Name=" } | Select-Object -First 1
    if (-not $line) { throw "$Name absent de .env (lancer ./scripts/init_env.ps1)" }
    ($line -replace "^$Name=", '').Trim()
}

# Renvoie @{ Code = <code HTTP>; Body = <réponse JSON désérialisée ou texte> }.
function Invoke-SiemOpenSearch([string]$Method, [string]$Path, [string]$Body = '') {
    $password = Get-SiemEnvValue 'OPENSEARCH_ADMIN_PASSWORD'
    $script = 'IFS= read -r cred; cred=$(printf %s "$cred" | tr -d ''\r\357\273\277''); ' +
        'curl -s --cacert /usr/share/opensearch/config/certs/ca.crt -u "$cred" -H Content-Type:application/json -X ' +
        $Method + " 'https://localhost:9200$Path' --data-binary @- -w '\n%{http_code}'"
    $out = @("admin:$password`n$Body" | docker compose exec -T opensearch sh -c $script 2>$null)
    if ($out.Count -eq 0) { throw 'OpenSearch injoignable (la stack est-elle démarrée ?)' }
    $code = [int]$out[-1]
    $text = ($out | Select-Object -SkipLast 1) -join "`n"
    $parsed = try { $text | ConvertFrom-Json } catch { $text }
    @{ Code = $code; Body = $parsed }
}

function Assert-SiemOk($Response, [string]$What) {
    if ($Response.Code -lt 200 -or $Response.Code -ge 300) {
        $detail = if ($Response.Body.error) { ($Response.Body.error | ConvertTo-Json -Compress -Depth 5) } else { $Response.Body }
        throw "$What : HTTP $($Response.Code) $detail"
    }
}
