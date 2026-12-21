#!/usr/bin/env bash
# Régénère les deux fichiers des règles de détection pour Kubernetes (lot 13a) :
#  - rules/kustomization.yaml : une ConfigMap par dossier de rules/ ;
#  - rules-volume.patch.yaml  : volume projeté qui reconstitue l'arborescence
#    dans /etc/siem/rules du moteur.
# À relancer après tout ajout ou retrait de règle ; la CI vérifie qu'ils sont à jour.
set -euo pipefail
export LC_ALL=C   # ordre de tri identique sur tous les postes et en CI
cd "$(dirname "$0")/../.."
k=deploy/kubernetes
mapfile -t dirs < <(find rules -type f ! -name .gitkeep -printf '%h\n' | sort -u)
cm_name() { echo "rules-${1#rules/}" | tr '/' '-'; }
files_of() { find "$1" -maxdepth 1 -type f ! -name .gitkeep -printf '%f\n' | sort; }
mkdir -p "$k/rules"
{
  echo "# FICHIER GÉNÉRÉ par deploy/kubernetes/sync-rules.sh : ne pas modifier à la main."
  echo "apiVersion: kustomize.config.k8s.io/v1beta1"
  echo "kind: Kustomization"
  echo "configMapGenerator:"
  for d in "${dirs[@]}"; do
    echo "  - name: $(cm_name "$d")"
    echo "    files:"
    files_of "$d" | while read -r f; do echo "      - ../../../$d/$f"; done
  done
} > "$k/rules/kustomization.yaml"
{
  echo "# FICHIER GÉNÉRÉ par deploy/kubernetes/sync-rules.sh : ne pas modifier à la main."
  echo "apiVersion: apps/v1"
  echo "kind: Deployment"
  echo "metadata:"
  echo "  name: siem-engine"
  echo "spec:"
  echo "  template:"
  echo "    spec:"
  echo "      volumes:"
  echo "        - name: rules"
  echo "          projected:"
  echo "            sources:"
  for d in "${dirs[@]}"; do
    echo "              - configMap:"
    echo "                  name: $(cm_name "$d")"
    echo "                  items:"
    files_of "$d" | while read -r f; do echo "                    - { key: $f, path: ${d#rules/}/$f }"; done
  done
} > "$k/rules-volume.patch.yaml"
echo "${#dirs[@]} dossiers, $(find rules -type f ! -name .gitkeep | wc -l) fichiers de règles"
