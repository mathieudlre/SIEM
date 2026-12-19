# Crée (ou remplace) un compte OpenSearch NOMINATIF pour un analyste (lot 4, ADR-0006),
# pour OpenSearch Dashboards (http://localhost:5601), avec l'un des rôles :
#   soc_analyst  : lecture des événements, alertes, santé et actions SOAR ;
#   soc_engineer : idem + lecture du journal d'audit (siem-audit).
# Le compte « admin » reste réservé à l'administration.
# Mot de passe : saisi sans écho, ou lu dans SIEM_NEW_PASSWORD (scripts). Il ne
# passe jamais en argument de ligne de commande.
# Usage : ./scripts/add_os_user.ps1 -Name alice -Role soc_analyst
#         ./scripts/add_os_user.ps1 -Name alice -Remove
param(
    [Parameter(Mandatory)][ValidatePattern('^[a-z0-9._-]{1,64}$')][string]$Name,
    [ValidateSet('soc_analyst', 'soc_engineer')][string]$Role = 'soc_analyst',
    [switch]$Remove
)
Set-Location (Join-Path $PSScriptRoot '..')
. (Join-Path $PSScriptRoot 'lib\OpenSearch.ps1')
if ($Name -in 'admin', 'kibanaserver', 'siem-vector', 'siem-engine', 'siem-soar') { throw "compte réservé : $Name" }
$path = "/_plugins/_security/api/internalusers/$Name"
if ($Remove) {
    $r = Invoke-SiemOpenSearch 'DELETE' $path
    if ($r.Code -eq 404) { throw "compte inconnu : $Name" }
    Assert-SiemOk $r "suppression de $Name"
    Write-Host "compte OpenSearch $Name supprimé"
    return
}
$password = $env:SIEM_NEW_PASSWORD
if (-not $password) {
    $s = Read-Host 'Mot de passe (OpenSearch exige majuscule, minuscule, chiffre, caractère spécial, 8+)' -AsSecureString
    $password = [Runtime.InteropServices.Marshal]::PtrToStringAuto([Runtime.InteropServices.Marshal]::SecureStringToBSTR($s))
}
$body = @{ password = $password; backend_roles = @($Role); description = "Analyste ($Role), créé par add_os_user.ps1" } | ConvertTo-Json -Compress
Assert-SiemOk (Invoke-SiemOpenSearch 'PUT' $path $body) "création de $Name"
Write-Host "compte OpenSearch $Name ($Role) prêt : http://localhost:5601"
