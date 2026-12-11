# -*- coding: utf-8 -*-
"""Classement des emplacements du Mac par niveau de risque.

Trois niveaux :
  vert   : régénérable ou jetable, la suppression ne casse rien
  orange : supprimable, mais tu perds des données ou des réglages : vérifie d'abord
  rouge  : système ou structure interne, ne jamais supprimer à la main

La première règle qui correspond gagne, donc les règles les plus précises
sont placées en premier. Compatible Python 3.9 (version fournie par Apple).
"""
import fnmatch
import os

HOME = os.path.expanduser("~")

VERT, ORANGE, ROUGE = "vert", "orange", "rouge"

# (motif, niveau, explication). "~" est remplacé par ton dossier personnel.
# Un motif couvre le chemin lui-même ET tout ce qu'il contient.
REGLES = [
    # ---------- Rouge : système et données internes ----------
    ("/System", ROUGE, "Système macOS, protégé en lecture seule (SIP). Ne jamais toucher."),
    ("/usr/local", ORANGE, "Outils installés par toi (Homebrew, etc.). Supprimer peut casser ces outils."),
    ("/usr", ROUGE, "Programmes Unix du système."),
    ("/bin", ROUGE, "Commandes de base du système."),
    ("/sbin", ROUGE, "Commandes d'administration du système."),
    ("/private/var/vm", ROUGE, "Mémoire virtuelle (swap) et image de veille. Gérées par macOS, se vident au redémarrage."),
    ("/private/var/db", ROUGE, "Bases de données du système (Spotlight, mises à jour, sécurité)."),
    ("/private/etc", ROUGE, "Configuration du système."),
    ("/private/var/folders", ORANGE, "Fichiers temporaires et caches des apps. macOS les nettoie tout seul ; supprimer pendant qu'une app tourne peut la faire planter. Préfère redémarrer."),
    ("/private/var/log", VERT, "Journaux système. Supprimables, mais nécessitent souvent les droits administrateur."),
    ("/private/tmp", VERT, "Fichiers temporaires, vidés au redémarrage."),
    ("/private", ROUGE, "Zone système."),
    ("/Library/Apple", ROUGE, "Composants Apple."),
    ("/Library/Caches", VERT, "Caches globaux, régénérés automatiquement (droits administrateur souvent nécessaires)."),
    ("/Library/Logs", VERT, "Journaux globaux, supprimables."),
    ("/Library/Updates", ORANGE, "Mises à jour macOS téléchargées en attente. Passe plutôt par Réglages Système."),
    ("/Library", ORANGE, "Réglages et composants partagés par toutes les apps. Supprime seulement les restes d'une app désinstallée que tu connais."),
    ("/cores", VERT, "Rapports de plantage bruts, inutiles au quotidien."),
    ("/Applications/Safari.app", ROUGE, "App Apple protégée par le système."),
    ("/Applications/*.app/*", ROUGE, "Intérieur d'une application : supprimer un morceau la casse. Supprime l'app entière si tu n'en veux plus."),
    ("/Applications/*.app", ORANGE, "Application. La supprimer la désinstalle ; ses données restent dans ~/Library (à nettoyer ensuite)."),

    # ---------- Ton dossier personnel : cas particuliers ----------
    ("~/.Trash", VERT, "Corbeille. La vider libère l'espace pour de bon."),
    ("~/Library/Keychains", ROUGE, "Trousseau : tous tes mots de passe. Ne jamais supprimer."),
    ("~/Library/Mobile Documents", ORANGE, "iCloud Drive. Supprimer ici supprime le fichier sur TOUS tes appareils. Pour gagner de la place sans rien perdre, utilise « Libérer l'espace local »."),
    ("~/Library/CloudStorage", ORANGE, "Stockage cloud (iCloud, Google Drive, OneDrive…). Supprimer ici supprime aussi dans le cloud."),
    ("~/Pictures/*.photoslibrary/*", ROUGE, "Intérieur de la photothèque. Ne jamais modifier à la main : supprime les photos depuis l'app Photos, sinon la photothèque peut être corrompue."),
    ("~/Pictures/*.photoslibrary", ORANGE, "Photothèque complète. Avec « Optimiser le stockage du Mac » activé dans Photos, les originaux restent sur iCloud et la place locale diminue."),
    ("~/Music/Music/*", ORANGE, "Bibliothèque Musique. Gère-la depuis l'app Musique."),
    ("~/Library/Application Support/MobileSync/Backup", ORANGE, "Sauvegardes d'iPhone/iPad. Supprimables (Finder > ton iPhone > Gérer les sauvegardes) si l'appareil est sauvegardé sur iCloud."),
    ("~/Library/Developer/Xcode/DerivedData", VERT, "Fichiers de compilation Xcode, régénérés automatiquement."),
    ("~/Library/Developer/Xcode/iOS DeviceSupport", VERT, "Symboles d'anciennes versions d'iOS, retéléchargés si besoin."),
    ("~/Library/Developer/CoreSimulator/Caches", VERT, "Caches du simulateur iOS."),
    ("~/Library/Developer/Xcode/Archives", ORANGE, "Archives de tes apps publiées. Garde celles encore en vente."),
    ("~/Library/Developer/CoreSimulator/Devices", ORANGE, "Simulateurs iOS. Supprime-les plutôt avec « xcrun simctl delete unavailable »."),
    ("~/Library/Caches/CloudKit", ORANGE, "Cache de synchronisation iCloud (com.apple.bird = iCloud Drive) : morceaux temporaires laissés pendant un envoi ou un téléchargement. Supprimables seulement quand iCloud ne synchronise rien (pas de nuage avec flèche dans le Finder). Ce service tourne en permanence en arrière-plan : inutile de quitter une app. S'ils réapparaissent vite, une synchro est en cours, laisse-les."),
    ("~/Library/Caches/com.apple.bird", ORANGE, "Cache d'iCloud Drive. Supprimable seulement quand iCloud ne synchronise rien (pas de nuage avec flèche dans le Finder). Ce service tourne en permanence : inutile de quitter une app."),
    ("~/Library/Caches/com.apple.*", VERT, "Cache d'un service d'Apple, régénéré automatiquement. Ces services tournent souvent en arrière-plan : le plus sûr est de supprimer juste après un redémarrage, avant d'ouvrir des apps."),
    ("~/Library/Caches", VERT, "Caches des apps : régénérés automatiquement. Quitte l'app concernée avant."),
    ("~/Library/Logs", VERT, "Journaux et rapports de plantage, supprimables."),
    ("~/Library/Containers/*/Data/Library/Caches", VERT, "Cache d'une app du Mac App Store, régénéré automatiquement."),
    ("~/Library/Group Containers", ORANGE, "Données partagées entre apps (Office, Messages…). Supprimer efface ces données."),
    ("~/Library/Containers", ORANGE, "Données des apps du Mac App Store. Supprimer efface les données de l'app."),
    ("~/Library/Mail", ORANGE, "Mails téléchargés. Ceux sur le serveur sont retéléchargés, les autres sont perdus. Gère-les depuis Mail."),
    ("~/Library/Messages", ORANGE, "Historique et pièces jointes de Messages. Supprime depuis l'app (Réglages > Messages > Conserver les messages)."),
    ("~/Library/Preferences", ORANGE, "Réglages des apps. Supprimer remet l'app à zéro."),
    ("~/Library/Application Support/Claude/vm_bundles", ORANGE, "Machine virtuelle de l'app Claude. Supprimable app fermée : elle est retéléchargée (plusieurs Go) la prochaine fois que tu utilises une fonction qui en a besoin, et l'environnement de travail repart de zéro."),
    ("~/Library/Application Support", ORANGE, "Données des apps (profils, bases, réglages). Supprime seulement le dossier d'une app que tu as désinstallée."),
    ("~/Library", ORANGE, "Bibliothèque personnelle. Ne supprime que ce que tu identifies clairement."),
    ("~/.cache", VERT, "Caches d'outils en ligne de commande, régénérés."),
    ("~/.npm", VERT, "Cache npm, régénéré."),
    ("~/.gradle/caches", VERT, "Cache Gradle, régénéré."),
    ("~/.cocoapods", VERT, "Cache CocoaPods, régénéré."),
    ("~/Downloads", ORANGE, "Téléchargements : souvent de vieux installeurs (.dmg, .zip) supprimables. Vérifie que tu n'en as plus besoin."),
    ("~/Desktop", ORANGE, "Fichier personnel. Si le Bureau est synchronisé avec iCloud, la suppression s'applique partout."),
    ("~/Documents", ORANGE, "Fichier personnel. Si Documents est synchronisé avec iCloud, la suppression s'applique partout."),
    ("~", ORANGE, "Fichier personnel : la suppression est définitive une fois la Corbeille vidée."),
]

# Fichiers repérés par leur nom, peu importe où ils sont.
NOMS_VERTS = {
    ".DS_Store": "Réglages d'affichage du Finder, recréé automatiquement.",
}
EXTENSIONS_INSTALLEURS = (".dmg", ".pkg", ".iso", ".xip")
# Dossiers de cache à l'intérieur de ~/Library/Application Support (Chrome, Slack, VS Code…).
NOMS_CACHES = {"Cache", "Caches", "Code Cache", "GPUCache", "CachedData", "ShaderCache",
               "GrShaderCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache",
               "CacheStorage", "Crashpad", "logs"}


def _motifs():
    out = []
    for motif, niveau, texte in REGLES:
        m = motif.replace("~", HOME, 1) if motif.startswith("~") else motif
        out.append((m, niveau, texte))
    return out


_COMPILES = _motifs()


def classer(chemin):
    """Renvoie (niveau, explication) pour un chemin absolu."""
    nom = os.path.basename(chemin)
    if nom in NOMS_VERTS:
        return VERT, NOMS_VERTS[nom]
    if chemin.lower().endswith(EXTENSIONS_INSTALLEURS) and (
        chemin.startswith(HOME + "/Downloads/") or chemin.startswith(HOME + "/Desktop/")
    ):
        return VERT, "Installeur (.dmg, .pkg…) : une fois l'app installée, il ne sert plus."
    support = HOME + "/Library/Application Support/"
    if chemin.startswith(support):
        parties = chemin[len(support):].split("/")
        if any(p in NOMS_CACHES for p in parties[1:]):
            return VERT, "Cache ou journaux d'une app, régénérés automatiquement. Quitte l'app avant."
    for motif, niveau, texte in _COMPILES:
        if "*" in motif:
            # Le motif correspond au chemin ou à l'un de ses dossiers parents.
            profondeur = motif.count("/")
            parties = chemin.split("/")
            if len(parties) - 1 >= profondeur:
                tete = "/".join(parties[: profondeur + 1])
                if fnmatch.fnmatchcase(tete, motif):
                    return niveau, texte
        elif chemin == motif or chemin.startswith(motif.rstrip("/") + "/"):
            return niveau, texte
    if chemin == "/":
        return ROUGE, "Racine du disque."
    return ORANGE, "Emplacement non répertorié : vérifie avant de supprimer."




# Dossiers qu'on peut vider mais jamais supprimer eux-mêmes.
_PROTEGES = [
    "/", "/Applications", "/Library", "/Library/Caches", "/Library/Logs", "/Users",
    "~", "~/Library", "~/Library/Caches", "~/Library/Logs", "~/Library/Application Support",
    "~/Library/Containers", "~/Library/Group Containers", "~/Library/Mobile Documents",
    "~/Library/CloudStorage", "~/Library/Preferences", "~/.Trash", "~/Desktop",
    "~/Documents", "~/Downloads", "~/Pictures", "~/Movies", "~/Music", "~/Public",
    "~/Applications",
]
PROTEGES = {p.replace("~", HOME, 1) if p.startswith("~") else p for p in _PROTEGES}


def suppression_autorisee(chemin):
    """Renvoie (autorisé, raison)."""
    if chemin.rstrip("/") in PROTEGES or chemin == "/":
        return False, "Dossier structurel : tu peux supprimer son contenu, pas le dossier lui-même."
    if chemin.startswith(HOME + "/.Trash/"):
        return False, "Déjà dans la Corbeille : vide-la depuis le Finder pour libérer l'espace."
    niveau, texte = classer(chemin)
    if niveau == ROUGE:
        return False, texte
    return True, ""


# ------------------------------------------------------------------
# « À quoi ça sert ? » : description du rôle d'un élément.
# ------------------------------------------------------------------

ROLES = [
    ("/System/Volumes/VM", "Mémoire virtuelle (swap) : macOS y écrit une partie de la RAM quand elle est pleine, et l'image de veille."),
    ("/System/Volumes/Preboot", "Fichiers de démarrage du Mac (nécessaires pour allumer l'ordinateur)."),
    ("/System/Volumes/Update", "Espace de travail des mises à jour macOS."),
    ("/System/Applications", "Apps fournies avec macOS (Mail, Plans, Notes…)."),
    ("/System/Library", "Cœur de macOS : pilotes, polices système, frameworks."),
    ("/System", "Système d'exploitation macOS, sur un volume scellé en lecture seule."),
    ("/usr/local", "Outils installés manuellement, souvent avec Homebrew."),
    ("/usr", "Commandes et bibliothèques Unix sur lesquelles repose macOS."),
    ("/opt/homebrew", "Homebrew : gestionnaire d'outils pour développeurs."),
    ("/private/var/folders", "Dossiers temporaires et caches que les apps créent pendant qu'elles tournent."),
    ("/private/var/vm", "Mémoire virtuelle et image de veille."),
    ("/private/var/db", "Bases internes de macOS : index Spotlight, reçus d'installation, sécurité."),
    ("/private/var/log", "Journaux d'activité du système."),
    ("/private", "Données internes d'Unix/macOS (temporaires, configuration, journaux)."),
    ("/Library/Application Support", "Données partagées par les apps pour tous les comptes du Mac."),
    ("/Library/Caches", "Caches partagés par tous les comptes du Mac."),
    ("/Library/Fonts", "Polices installées pour tous les comptes."),
    ("/Library", "Bibliothèque commune à tous les comptes : réglages, extensions, données d'apps."),
    ("/Applications", "Dossier des applications installées."),
    ("~/.Trash", "Corbeille : fichiers supprimés mais pas encore effacés."),
    ("~/Library/Mobile Documents/com~apple~CloudDocs", "iCloud Drive : tes fichiers synchronisés avec iCloud."),
    ("~/Library/Mobile Documents", "Données iCloud des apps (Pages, Numbers, Aperçu…) et ton iCloud Drive."),
    ("~/Library/CloudStorage", "Dossiers synchronisés par des services cloud (iCloud, Google Drive, OneDrive, Dropbox)."),
    ("~/Library/Caches", "Caches : copies temporaires que les apps gardent pour aller plus vite (images, pages web, aperçus)."),
    ("~/Library/Logs", "Journaux et rapports de plantage des apps."),
    ("~/Library/Application Support/Claude/vm_bundles", "Machine virtuelle Linux de l'app Claude pour Mac : c'est là que Claude exécute du code et des commandes en isolation, sans toucher à ton Mac."),
    ("~/Library/Application Support/MobileSync/Backup", "Sauvegardes locales de ton iPhone ou iPad faites par le Finder."),
    ("~/Library/Application Support", "Données des apps : profils, bases de données, fichiers téléchargés par les apps."),
    ("~/Library/Containers", "Données des apps du Mac App Store, isolées dans leur « bac à sable »."),
    ("~/Library/Group Containers", "Données partagées entre plusieurs apps d'un même éditeur (Office, Messages, Notes…)."),
    ("~/Library/Mail", "Mails et pièces jointes téléchargés par l'app Mail."),
    ("~/Library/Messages", "Historique et pièces jointes de l'app Messages."),
    ("~/Library/Preferences", "Réglages de chaque app (fichiers .plist)."),
    ("~/Library/Keychains", "Trousseau : mots de passe, certificats, clés."),
    ("~/Library/Developer", "Fichiers de développement Xcode : compilations, simulateurs, symboles."),
    ("~/Library/Containers/com.apple.Safari", "Données de Safari."),
    ("~/Library", "Bibliothèque personnelle : réglages et données de toutes tes apps."),
    ("~/Downloads", "Téléchargements : fichiers récupérés depuis Internet ou reçus."),
    ("~/Desktop", "Bureau."),
    ("~/Documents", "Documents personnels."),
    ("~/Pictures", "Images et photothèque."),
    ("~/Movies", "Vidéos (et projets iMovie ou Final Cut)."),
    ("~/Music", "Musique, podcasts et projets GarageBand."),
    ("~/.npm", "Cache des paquets npm (développement JavaScript)."),
    ("~/.cache", "Caches d'outils en ligne de commande."),
    ("~", "Ton dossier personnel."),
]

EXTENSIONS = {
    ".dmg": "Image disque : sert à installer une app. Inutile une fois l'app installée.",
    ".pkg": "Paquet d'installation. Inutile une fois l'installation faite.",
    ".img": "Image disque (le disque complet d'une machine virtuelle ou d'un système).",
    ".iso": "Image disque (souvent un système à installer).",
    ".xip": "Archive signée par Apple (souvent un Xcode à installer).",
    ".zip": "Archive compressée.", ".rar": "Archive compressée.", ".7z": "Archive compressée.",
    ".mov": "Vidéo.", ".mp4": "Vidéo.", ".mkv": "Vidéo.", ".avi": "Vidéo.", ".m4v": "Vidéo.",
    ".jpg": "Photo.", ".jpeg": "Photo.", ".heic": "Photo (format iPhone).", ".png": "Image.",
    ".raw": "Photo brute.", ".dng": "Photo brute.", ".mp3": "Musique.", ".m4a": "Audio.",
    ".wav": "Audio non compressé.", ".pdf": "Document PDF.", ".docx": "Document Word.",
    ".xlsx": "Tableur Excel.", ".pptx": "Présentation PowerPoint.", ".pages": "Document Pages.",
    ".key": "Présentation Keynote.", ".numbers": "Tableur Numbers.",
    ".app": "Application.", ".photoslibrary": "Photothèque de l'app Photos.",
    ".musiclibrary": "Bibliothèque de l'app Musique.", ".imovielibrary": "Bibliothèque iMovie.",
    ".fcpbundle": "Bibliothèque Final Cut Pro.", ".band": "Projet GarageBand.",
    ".log": "Journal d'activité.", ".ips": "Rapport de plantage.", ".crash": "Rapport de plantage.",
    ".sqlite": "Base de données d'une app.", ".db": "Base de données d'une app.",
    ".plist": "Fichier de réglages.", ".vmdk": "Disque de machine virtuelle.",
    ".utm": "Machine virtuelle UTM.", ".pvm": "Machine virtuelle Parallels.",
    ".ipa": "App iPhone téléchargée.", ".ipsw": "Fichier de mise à jour iPhone/iPad (retéléchargeable).",
    ".icloud": "Fichier iCloud non téléchargé (simple raccourci).",
}

EDITEURS = {
    "com.apple.": "Apple", "com.google.": "Google", "com.microsoft.": "Microsoft",
    "com.adobe.": "Adobe", "com.spotify.": "Spotify", "com.tinyspeck.slackmacgap": "Slack",
    "us.zoom.": "Zoom", "com.hnc.Discord": "Discord", "com.brave.": "Brave",
    "org.mozilla.": "Firefox", "com.openai.": "OpenAI", "com.anthropic.": "Anthropic",
}


def _app_concernee(chemin):
    """Devine l'app à qui appartient un dossier de ~/Library."""
    for racine in ("/Library/Caches/", "/Library/Application Support/", "/Library/Containers/",
                   "/Library/Group Containers/", "/Library/Logs/", "/Library/Preferences/"):
        i = chemin.find(racine)
        if i == -1:
            continue
        reste = chemin[i + len(racine):].split("/")
        if not reste or not reste[0]:
            return None
        nom = reste[0]
        if nom.startswith("group."):
            nom = nom[6:]
        if len(nom) > 11 and nom[10] == "." and nom[:10].isalnum() and nom[:10].isupper():
            nom = nom[11:]  # identifiant d'équipe Apple (ex. UBF8T346G9.Office)
        if nom.endswith(".plist"):
            nom = nom[:-6]
        for prefixe, editeur in EDITEURS.items():
            if nom.startswith(prefixe):
                suite = nom[len(prefixe):].split(".")[-1] if nom != prefixe else ""
                return "%s (%s)" % (suite or editeur, editeur) if suite else editeur
        if nom.count(".") >= 2:  # identifiant du type com.editeur.app
            return nom.split(".")[-1]
        return nom
    return None


def decrire(chemin, est_dossier=False):
    """Phrase qui explique à quoi sert l'élément."""
    nom = os.path.basename(chemin)
    if nom == ".DS_Store":
        return "Fichier caché du Finder qui mémorise l'affichage du dossier (taille des icônes, tri)."
    morceaux = []
    app = _app_concernee(chemin)
    base, ext = os.path.splitext(nom.lower())
    if nom.lower() in ("cache", "caches", "code cache", "gpucache", "cacheddata") and app:
        return "Cache de l'app « %s » : copie temporaire pour l'accélérer, recréée automatiquement." % app
    if ext == ".app":
        return "Application « %s »." % nom[:-4]
    if ext in EXTENSIONS:
        morceaux.append(EXTENSIONS[ext])
    for motif, texte in ROLES:
        m = motif.replace("~", HOME, 1) if motif.startswith("~") else motif
        if chemin == m or chemin.startswith(m.rstrip("/") + "/"):
            if chemin == m or not morceaux:
                morceaux.append(texte if chemin == m else "Fait partie de : " + texte[0].lower() + texte[1:])
            break
    if app and chemin.rstrip("/").count("/") >= 4:
        morceaux.insert(0, "Appartient à l'app « %s »." % app)
    return " ".join(morceaux) or ("Dossier." if est_dossier else "Fichier.")


# ------------------------------------------------------------------
# Nettoyage rapide : seulement le « vert » le plus sûr.
# ------------------------------------------------------------------
# Même vert, ces éléments sont exclus de la liste « Nettoyage rapide » :
# - caches d'Apple (iCloud, CloudKit, Photos…) : leur suppression peut relancer
#   une synchronisation complète ou perturber des services du système ;
# - zones système (/private, /Library) qui demandent un mot de passe admin ;
# - installeurs (.dmg, .pkg) : parfois la seule copie d'un logiciel acheté ;
# - la Corbeille (elle se vide depuis le Finder).
EXCLUS_RAPIDE = [
    "~/Library/Caches/com.apple.*", "~/Library/Caches/CloudKit", "~/Library/Caches/FamilyCircle",
    "~/Library/Caches/GeoServices", "~/Library/Containers/com.apple.*",
    "~/Library/Application Support/com.apple.*", "~/.Trash", "/private", "/Library", "/cores",
]


def nettoyage_rapide(chemin):
    """Vrai si l'élément peut figurer dans le nettoyage rapide."""
    if classer(chemin)[0] != VERT or not suppression_autorisee(chemin)[0]:
        return False
    if chemin.lower().endswith(EXTENSIONS_INSTALLEURS) or os.path.basename(chemin) == ".DS_Store":
        return False
    for motif in EXCLUS_RAPIDE:
        m = motif.replace("~", HOME, 1) if motif.startswith("~") else motif
        if "*" in m:
            profondeur = m.count("/")
            tete = "/".join(chemin.split("/")[: profondeur + 1])
            if fnmatch.fnmatchcase(tete, m):
                return False
        elif chemin == m or chemin.startswith(m + "/"):
            return False
    return True
