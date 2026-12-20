# Comptes nominatifs TEMPORAIRES pour les scripts de vérification (lot 4).
# Mot de passe aléatoire jamais affiché ; jeton d'API gardé en mémoire seulement ;
# comptes supprimés par Remove-CheckUsers (à appeler dans un bloc finally).
# Prérequis : $siemctl (chemin de siemctl.exe compilé) défini par l'appelant.

$script:checkUsers = @()

function New-CheckUser([string]$Name, [string]$Role) {
    $b = New-Object byte[] 24
    [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
    $env:SIEM_NEW_PASSWORD = [Convert]::ToBase64String($b)
    try { $token = (& $siemctl user add $Name --role $Role 2>$null | Select-Object -Last 1) }
    finally { Remove-Item env:SIEM_NEW_PASSWORD -ErrorAction SilentlyContinue }
    if ($LASTEXITCODE -ne 0 -or $token -notmatch '^siem_[0-9a-f]{64}$') { throw "création du compte $Name impossible" }
    $script:checkUsers += $Name
    $token
}

function Remove-CheckUsers {
    foreach ($u in $script:checkUsers) { & $siemctl user remove $u 2>$null | Out-Null }
    $script:checkUsers = @()
}

# Attend que siem-api ait relu le fichier d'utilisateurs (toutes les 10 s). Depuis le
# lot 6b, siem-api est le seul service qui authentifie les analystes.
function Wait-SoarUser([string]$Token, [string]$BaseUrl = 'http://localhost:9104') {
    $deadline = (Get-Date).AddSeconds(30)
    do {
        try {
            $r = Invoke-WebRequest -UseBasicParsing "$BaseUrl/api/whoami" -Headers @{ Authorization = "Bearer $Token" } -TimeoutSec 3
            if ($r.StatusCode -eq 200) { return }
        } catch { Start-Sleep -Seconds 2 }
    } while ((Get-Date) -lt $deadline)
    throw "$BaseUrl ne reconnaît pas le compte de vérification (fichier d'utilisateurs non relu ?)"
}
