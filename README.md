# Analyseur de stockage pour Mac

*[English version](README.en.md)*

Un petit outil local pour voir **tout** ce qui occupe le disque de ton Mac (caches et ~/Library compris), savoir ce qu'on peut supprimer **sans risque**, et l'envoyer à la Corbeille.

- Aucune dépendance : un script Python 3 (version fournie par Apple, 3.9+) et une page web locale.
- Rien ne sort de ton Mac : le serveur n'écoute que sur `127.0.0.1`.
- Chaque élément a un niveau de risque et une explication : à quoi il sert, où il est stocké, ce que tu risques en le supprimant.

> ⚠️ **Avertissement.** Cet outil peut supprimer des fichiers. Il les envoie à la Corbeille (récupérables tant qu'elle n'est pas vidée) et bloque les éléments système, mais **tu restes responsable de ce que tu supprimes**. Fais une sauvegarde Time Machine avant un gros ménage. Logiciel fourni « tel quel », sans garantie (voir [LICENSE](LICENSE)).

## Installation

1. Télécharge le dépôt (bouton vert **Code > Download ZIP**) ou clone-le :
   ```
   git clone https://github.com/oAlphq/stockage_optimiser_macos.git ~/outil-stockage
   ```
   Place-le **hors d'iCloud** (par exemple `~/outil-stockage`, pas dans Documents ou Bureau s'ils sont synchronisés).
2. **Accès complet au disque** : Réglages Système > Confidentialité et sécurité > Accès complet au disque > active **Terminal** (ajoute-le avec « + » s'il n'est pas dans la liste). Sans ça, l'outil ne voit pas Mail, Messages, Safari et plusieurs dossiers de ~/Library.
3. Si macOS propose d'installer les « outils de ligne de commande » au premier lancement, accepte : c'est ce qui fournit Python 3.

## Lancement

```
cd ~/outil-stockage
python3 stockage.py
```

La page s'ouvre dans ton navigateur. Laisse la fenêtre Terminal ouverte pendant l'utilisation ; `Ctrl+C` pour arrêter.

Pour lancer par double-clic : `chmod +x Lancer.command` une fois, puis clic droit > **Ouvrir** sur `Lancer.command` la première fois (macOS demande une confirmation pour les scripts téléchargés).

Raccourci Terminal facultatif :
```
echo "alias stockage_optimiser='python3 ~/outil-stockage/stockage.py'" >> ~/.zshrc && source ~/.zshrc
```

## Les niveaux de risque

| | Niveau | Exemples |
|---|---|---|
| 🟢 | **Sans risque** | Caches, journaux, installeurs, fichiers de compilation. Recréés automatiquement. |
| 🟠 | **À vérifier** | Tes fichiers, données d'apps, réglages, iCloud. Supprimables, mais rien ne les recréera. |
| 🔴 | **Système** | Affiché pour information ; la suppression est **bloquée** par l'outil. |

Les règles sont dans [`regles.py`](regles.py) et faciles à adapter.

## Les onglets

- **Nettoyage rapide** : uniquement des caches et journaux d'apps tierces, recréés automatiquement.
- **À supprimer ?** : fichiers sans importance pour le Mac mais que toi seul peux juger (installeurs, vieux téléchargements, restes d'apps désinstallées, sauvegardes iPhone, gros fichiers oubliés, caches Apple). Rien n'est coché d'office.
- **Explorer tout le disque**, **Plus gros fichiers**, **iCloud**, **Données système**.

Clique sur une ligne : le panneau de gauche explique l'élément.

## Sécurité

- Le scan est en **lecture seule**.
- La suppression passe par le Finder, donc « Remettre » fonctionne depuis la Corbeille. L'espace n'est libéré qu'une fois la Corbeille vidée.
- Un élément iCloud supprimé l'est **sur tous tes appareils**. Utilise plutôt « Libérer l'espace local » (`brctl evict`).
- Le serveur n'écoute que sur `127.0.0.1` et chaque lancement crée un jeton secret différent : aucune autre machine ni autre site ne peut piloter l'outil.
- Le code est court et lisible (≈ 1 400 lignes, sans dépendance) : n'hésite pas à le relire avant de l'utiliser.

## Contribuer

Les signalements et propositions (nouvelles règles dans `regles.py`, corrections) sont les bienvenus via les *Issues* et *Pull requests*.

## Licence

[MIT](LICENSE)
