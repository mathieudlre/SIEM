# Lance les tests unitaires de normalisation Vector (collectors/vector/tests/).
# Conteneur isolé : configs en lecture seule, secrets factices, AUCUN volume de
# données (les tests ne doivent pas toucher les buffers du Vector en service).
# Code de sortie non nul si un test échoue.
# Usage : ./scripts/test_vector.ps1
Set-Location (Join-Path $PSScriptRoot '..')
$image = 'timberio/vector:0.63.0-debian@sha256:66a72f7c2ba5e0a8a188cf8d5ea50eb7f9802b24150190fed33e577eb60bba54'
$secrets = Join-Path ([IO.Path]::GetTempPath()) ('vector-test-secrets-' + [guid]::NewGuid())
New-Item -ItemType Directory $secrets | Out-Null
try {
    foreach ($s in 'opensearch_vector_password', 'nats_vector_password', 'replay_password') {
        [IO.File]::WriteAllText((Join-Path $secrets $s), 'secret-de-test')
    }
    docker run --rm `
        -v "${PWD}\collectors\vector:/etc/vector:ro" `
        -v "${secrets}:/run/secrets:ro" `
        --entrypoint vector $image `
        test '/etc/vector/conf.d/*.yaml' '/etc/vector/tests/*.yaml' 2>&1 |
        Where-Object { $_ -notmatch ' (INFO|WARN) ' }
    $code = $LASTEXITCODE
}
finally {
    Remove-Item -Recurse -Force $secrets
}
exit $code
