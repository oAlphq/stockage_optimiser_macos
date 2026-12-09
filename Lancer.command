#!/bin/bash
# Double-clique sur ce fichier pour lancer l'analyseur de stockage.
cd "$(dirname "$0")"
if ! /usr/bin/xcrun --find python3 >/dev/null 2>&1 && ! command -v python3 >/dev/null 2>&1; then
  echo "Python 3 n'est pas installé. macOS va proposer d'installer les outils de ligne de commande."
fi
python3 stockage.py
