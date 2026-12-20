# Lot 12 : installe le modèle de langage de l'assistant dans le volume
# « ollama-models ». Seule étape qui a besoin d'Internet : le service ollama de la
# pile tourne ensuite sur le réseau interne siem-ai, sans aucune sortie.
# Un conteneur TEMPORAIRE (même image, réseau par défaut) télécharge le modèle,
# affiche son empreinte et sa licence, puis s'arrête.
# Usage : ./scripts/pull_model.ps1 [-Model qwen3:4b]
param([string]$Model = '')
$ErrorActionPreference = 'Continue'   # la progression d'ollama passe par stderr : seul le code de sortie compte
Set-Location (Join-Path $PSScriptRoot '..')
. (Join-Path $PSScriptRoot 'lib\OpenSearch.ps1')
if (-not $Model) { try { $Model = Get-SiemEnvValue 'AI_LLM_MODEL' } catch { $Model = '' } }
if (-not $Model) { $Model = 'qwen3:4b' }
$image = (Select-String -Path docker-compose.yml -Pattern '^\s+image: (ollama/ollama:\S+)').Matches[0].Groups[1].Value
Write-Host "Téléchargement de $Model avec $image (volume siem-lab_ollama-models)"
docker volume create siem-lab_ollama-models | Out-Null
$script = "ollama serve >/dev/null 2>&1 & sleep 3; ollama pull '$Model' && ollama show '$Model' && ollama list"
docker run --rm -v siem-lab_ollama-models:/root/.ollama --entrypoint sh $image -c $script 2>$null
if ($LASTEXITCODE -ne 0) { throw "échec du téléchargement de $Model" }
Write-Host "Modèle prêt. Démarrage : docker compose --profile ai up -d" -ForegroundColor Green
