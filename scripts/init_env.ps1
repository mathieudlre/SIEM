# Crée ou complète .env à partir de .env.example : chaque valeur CHANGE_ME (ou
# absente) reçoit un secret aléatoire. Les valeurs déjà renseignées ne sont JAMAIS
# modifiées, et aucune valeur n'est affichée. Relançable sans risque : utile après
# une mise à jour qui ajoute des clés (par exemple les comptes de la phase 7).
# Usage : ./scripts/init_env.ps1
Set-Location (Join-Path $PSScriptRoot '..')
$utf8 = New-Object Text.UTF8Encoding $false
$rng = [Security.Cryptography.RandomNumberGenerator]::Create()
function New-Secret([int]$bytes = 24) {
    $b = New-Object byte[] $bytes; $rng.GetBytes($b)
    [Convert]::ToBase64String($b) -replace '[+/=]', ''   # alphanumérique : sans risque pour Compose
}

$current = @{}
if (Test-Path .env) {
    foreach ($l in Get-Content .env) { if ($l -match '^([A-Z0-9_]+)=(.*)$') { $current[$Matches[1]] = $Matches[2] } }
}
$out = @(); $added = @(); $kept = 0
foreach ($line in Get-Content .env.example) {
    if ($line -notmatch '^([A-Z0-9_]+)=(.*)$') { $out += $line; continue }
    $key, $example = $Matches[1], $Matches[2]
    if ($current.ContainsKey($key) -and $current[$key] -ne 'CHANGE_ME') { $out += "$key=$($current[$key])"; $kept++; continue }
    if ($example -ne 'CHANGE_ME') { $out += $line; continue }   # valeur par défaut documentée
    # OpenSearch exige majuscule, minuscule, chiffre et caractère spécial pour admin
    $value = if ($key -eq 'OPENSEARCH_ADMIN_PASSWORD') { "Siem-$(New-Secret 18)_7a" } else { New-Secret }
    $out += "$key=$value"; $added += $key
}
# Clés présentes dans .env mais pas dans l'exemple (réglages personnels) : conservées
$known = (Get-Content .env.example | Where-Object { $_ -match '^([A-Z0-9_]+)=' } | ForEach-Object { ($_ -split '=')[0] })
$extra = $current.Keys | Where-Object { $_ -notin $known } | Sort-Object
if ($extra) { $out += ''; $out += '# --- Réglages locaux (absents de .env.example) ---'; $out += ($extra | ForEach-Object { "$_=$($current[$_])" }) }

[IO.File]::WriteAllText("$PWD\.env", (($out -join "`n") + "`n"), $utf8)
Write-Host "$kept valeur(s) conservée(s) ; $($added.Count) secret(s) généré(s)$(if ($added) { ' : ' + ($added -join ', ') })"
