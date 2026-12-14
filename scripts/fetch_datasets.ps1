# Télécharge des datasets Windows RÉELS d'OTRF Security-Datasets (licence MIT)
# dans datasets/otrf/ (ignoré par git), puis on les rejoue avec siemctl :
#   ./scripts/fetch_datasets.ps1
#   cd engine; cargo run -q --release -p siemctl -- replay --source windows ..\datasets\otrf\*.json
#
# Version figée (commit) : le contenu ne change pas d'un téléchargement à l'autre.
# Catalogue : https://github.com/OTRF/Security-Datasets/tree/master/datasets/atomic/windows
$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')

$commit = 'd9d40ef123d2c87d5d3df28c96bcab4f0faccc87'
$datasets = @(
    # vidage de LSASS avec rundll32 + comsvcs.dll MiniDump (T1003.001)
    'credential_access/host/psh_lsass_memory_dump_comsvcs'
    # PowerShell qui ouvre un listener HTTP (T1059.001)
    'execution/host/psh_powershell_httplistener'
)

$out = Join-Path $PWD 'datasets\otrf'
New-Item -ItemType Directory -Force $out | Out-Null
foreach ($d in $datasets) {
    $name = Split-Path $d -Leaf
    $url = "https://raw.githubusercontent.com/OTRF/Security-Datasets/$commit/datasets/atomic/windows/$d.zip"
    # Chaque archive est extraite dans un dossier temporaire neuf, puis seul le JSON est gardé
    $tmp = Join-Path ([IO.Path]::GetTempPath()) ("otrf-" + [guid]::NewGuid())
    New-Item -ItemType Directory $tmp | Out-Null
    try {
        Invoke-WebRequest -UseBasicParsing $url -OutFile (Join-Path $tmp "$name.zip")
        Expand-Archive (Join-Path $tmp "$name.zip") -DestinationPath (Join-Path $tmp 'x')
        $json = Get-ChildItem (Join-Path $tmp 'x') -Recurse -Filter *.json | Select-Object -First 1
        if (-not $json) { throw "pas de fichier JSON dans $name.zip" }
        Copy-Item $json.FullName (Join-Path $out "$name.json") -Force
        $lines = (Get-Content (Join-Path $out "$name.json") | Measure-Object -Line).Lines
        Write-Host ("{0,-40} {1,6} événements" -f $name, $lines)
    }
    finally {
        Remove-Item -Recurse -Force $tmp
    }
}
Write-Host "Datasets dans $out"
