# Exporte le certificat PUBLIC de la CA du lab dans lab-ca.crt (racine du dépôt,
# ignoré par git). siemctl s'en sert pour vérifier le certificat HTTPS de l'entrée
# de rejeu de Vector (lot 3) ; curl peut l'utiliser avec --cacert.
# Aucune clé privée n'est copiée. À relancer si le volume « certs » est recréé.
# Usage : ./scripts/export_ca.ps1
Push-Location (Join-Path $PSScriptRoot '..')
try {
    docker compose cp opensearch:/usr/share/opensearch/config/certs/ca.crt ./lab-ca.crt 2>&1 | Out-Null
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path lab-ca.crt)) { throw 'export de la CA impossible (OpenSearch est-il démarré ?)' }
    Write-Host "CA du lab exportée : $((Resolve-Path lab-ca.crt).Path)"
}
finally { Pop-Location }
