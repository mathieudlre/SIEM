# Lance les tests unitaires de normalisation Vector (collectors/vector/tests/).
# Utilise le service "vector" du compose (mêmes montages et secrets), sans
# démarrer ses dépendances. Code de sortie non nul si un test échoue.
# Usage : ./scripts/test_vector.ps1
Set-Location (Join-Path $PSScriptRoot '..')
docker compose run --rm --no-deps --entrypoint vector vector test '/etc/vector/conf.d/*.yaml' '/etc/vector/tests/*.yaml' 2>&1 |
    Where-Object { $_ -notmatch ' INFO ' }
exit $LASTEXITCODE
