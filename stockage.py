#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Analyseur de stockage pour Mac.

Lance un petit serveur sur ton Mac (127.0.0.1 uniquement, rien ne sort sur
Internet) et ouvre une page dans ton navigateur. Le scan est en lecture
seule ; la suppression envoie les éléments à la Corbeille.

Usage : python3 stockage.py   (ou double-clic sur « Lancer.command »)
Compatible Python 3.9+ (version fournie par Apple), sans dépendance.
"""
import heapq
import json
import os
import secrets
import shutil
import stat
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

ICI = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ICI)
import regles  # noqa: E402

HOME = regles.HOME
PORT = 8765
JETON = secrets.token_urlsafe(24)

# Volumes à ne pas parcourir : doublons (firmlinks APFS) ou disques externes.
IGNORES = {"/System/Volumes/Data", "/Volumes", "/dev", "/net", "/home", "/automount", "/proc", "/sys"}
SF_DATALESS = 0x40000000  # fichier iCloud dont le contenu n'est pas sur le Mac
NB_GROS_FICHIERS = 300

VERROU = threading.Lock()
ETAT = {
    "statut": "jamais",  # jamais | en_cours | termine
    "debut": None,
    "fin": None,
    "chemin_courant": "",
    "nb_fichiers": 0,
    "nb_dossiers": 0,
    "octets": 0,
    "inaccessibles": 0,
}
# chemin du dossier -> [octets sur le disque, octets seulement dans iCloud, nb fichiers]
INDEX = {}
GROS_FICHIERS = []  # tas (taille, chemin)
SUGGESTIONS = []
INACCESSIBLES = []
A_TRIER = {}  # chemin -> catégorie (voir CATEGORIES)

# Catégories de l'onglet « À trier » : pas critiques pour le Mac, à toi de décider.
CATEGORIES = {
    "installeurs": ("Installeurs", "Fichiers .dmg, .pkg, .iso… qui servent à installer une app. Une fois l'app installée, ils ne servent plus, sauf si c'est ta seule copie d'un logiciel payant."),
    "restes": ("Restes d'apps désinstallées", "Données laissées par une app qui n'est plus dans Applications. Si tu ne comptes pas la réinstaller, tu peux les supprimer."),
    "iphone": ("Sauvegardes d'iPhone / iPad", "Sauvegardes locales faites par le Finder. Inutiles si ton appareil est sauvegardé sur iCloud ou si tu ne l'as plus."),
    "telechargements": ("Vieux téléchargements", "Fichiers de ton dossier Téléchargements pas modifiés depuis plus de 6 mois."),
    "archives": ("Archives compressées", "Fichiers .zip, .rar, .7z dans Téléchargements ou sur le Bureau : souvent déjà décompressés."),
    "oublies": ("Gros fichiers oubliés", "Fichiers de plus de 100 Mo pas modifiés depuis plus d'un an, hors bibliothèques d'apps."),
    "caches_apple": ("Caches d'Apple", "Caches de services Apple, exclus du nettoyage rapide : recréés automatiquement, mais leur suppression peut relancer une synchronisation iCloud ou ralentir le Mac un moment."),
}
SIX_MOIS = 182 * 86400
UN_AN = 365 * 86400
ARCHIVES = (".zip", ".rar", ".7z", ".tar", ".gz", ".tgz")


# ----------------------------------------------------------------- scan

def _taille(st):
    """Octets réellement occupés sur le disque, et octets restés dans iCloud."""
    disque = getattr(st, "st_blocks", 0) * 512
    flags = getattr(st, "st_flags", 0)
    icloud = st.st_size if (flags & SF_DATALESS) else 0
    return disque, icloud


def _sur(it):
    """Parcourt un scandir sans s'arrêter si une entrée est illisible."""
    while True:
        try:
            yield next(it)
        except StopIteration:
            return
        except OSError:
            with VERROU:
                ETAT["inaccessibles"] += 1
            return


def _scanner_dossier(chemin, inodes, gros):
    total_disque = total_icloud = nb = 0
    locaux = octets_locaux = 0
    with VERROU:
        ETAT["chemin_courant"] = chemin
        ETAT["nb_dossiers"] += 1
    try:
        it = os.scandir(chemin)
    except OSError:
        with VERROU:
            ETAT["inaccessibles"] += 1
            if len(INACCESSIBLES) < 200:
                INACCESSIBLES.append(chemin)
        INDEX[chemin] = [0, 0, 0, True]
        return 0, 0, 0
    with it:
        for e in _sur(it):
            p = e.path
            try:
                st = e.stat(follow_symlinks=False)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                if p in IGNORES:
                    continue
                d, i, n = _scanner_dossier(p, inodes, gros)
                total_disque += d + st.st_blocks * 512
                total_icloud += i
                nb += n
                continue
            if st.st_nlink > 1:
                cle = (st.st_dev, st.st_ino)
                if cle in inodes:
                    continue
                inodes.add(cle)
            d, i = _taille(st)
            if d >= 1024 * 1024 and p.startswith(HOME + "/"):
                _reperer_a_trier(p, st, d)
            total_disque += d
            total_icloud += i
            nb += 1
            locaux += 1
            octets_locaux += d
            if d > 0:
                if len(gros) < NB_GROS_FICHIERS:
                    heapq.heappush(gros, (d, p))
                elif d > gros[0][0]:
                    heapq.heapreplace(gros, (d, p))
    INDEX[chemin] = [total_disque, total_icloud, nb, False]
    with VERROU:
        ETAT["nb_fichiers"] += locaux
        ETAT["octets"] += octets_locaux
    return total_disque, total_icloud, nb


def _reperer_a_trier(p, st, d):
    """Appelé pour chaque fichier de plus de 1 Mo dans ton dossier personnel."""
    if p.startswith(HOME + "/.Trash/") or p.startswith(HOME + "/Library/Mobile Documents/") \
            or ".photoslibrary/" in p or ".app/" in p:
        return
    bas = p.lower()
    age = time.time() - st.st_mtime
    dl = p.startswith(HOME + "/Downloads/")
    if bas.endswith(regles.EXTENSIONS_INSTALLEURS + (".ipsw",)) and "/Library/" not in p:
        A_TRIER[p] = "installeurs"
    elif bas.endswith(ARCHIVES) and (dl or p.startswith(HOME + "/Desktop/")):
        A_TRIER[p] = "archives"
    elif dl and age > SIX_MOIS:
        A_TRIER[p] = "telechargements"
    elif d >= 100 * 1024 * 1024 and age > UN_AN and not p.startswith(HOME + "/Library/"):
        A_TRIER[p] = "oublies"


# Dossiers « éditeur » de ~/Library (Application Support, Caches…) : ils ne
# portent pas le nom d'une app mais celui de l'entreprise, et servent à
# plusieurs de ses apps. Chaque entrée : préfixes d'identifiant, mots dans le nom.
EDITEURS_DOSSIERS = {
    "google": (("com.google.",), ("chrome", "google", "android studio")),
    "microsoft": (("com.microsoft.",), ("microsoft", "onedrive", "visual studio")),
    "adobe": (("com.adobe.",), ("adobe", "photoshop", "illustrator", "lightroom", "acrobat",
                                "premiere", "after effects", "indesign", "creative cloud")),
    "jetbrains": (("com.jetbrains.", "com.google.android.studio"),
                  ("intellij", "pycharm", "webstorm", "clion", "rider", "goland", "phpstorm",
                   "rubymine", "datagrip", "fleet", "toolbox", "android studio")),
    "mozilla": (("org.mozilla.",), ("firefox", "thunderbird")),
    "firefox": (("org.mozilla.",), ("firefox",)),
    "thunderbird": (("org.mozilla.",), ("thunderbird",)),
    "bravesoftware": (("com.brave.",), ("brave",)),
    "code": (("com.microsoft.vscode",), ("visual studio code",)),
    "autodesk": (("com.autodesk.",), ("autodesk", "autocad", "maya")),
    "blackmagic design": (("com.blackmagic-design.",), ("davinci", "resolve")),
    "unity": (("com.unity3d.",), ("unity",)),
    "logitech": (("com.logi.", "com.logitech."), ("logitech", "logi options")),
    "parallels": (("com.parallels.",), ("parallels",)),
    "steam": (("com.valvesoftware.",), ("steam",)),
    "epic": (("com.epicgames.",), ("epic games",)),
    "discord": (("com.hnc.discord",), ("discord",)),
    "slack": (("com.tinyspeck.",), ("slack",)),
    "spotify": (("com.spotify.",), ("spotify",)),
    "zoom.us": (("us.zoom.",), ("zoom",)),
    "openai": (("com.openai.",), ("chatgpt", "codex")),
    "anthropic": (("com.anthropic.",), ("claude",)),
    "github": (("com.github.",), ("github",)),
    "docker": (("com.docker.",), ("docker",)),
}


def _apps_installees():
    """Identifiants (com.editeur.app) et noms des apps installées."""
    ids, noms = set(), set()
    import plistlib

    def lire(chemin_app, n):
        noms.add(n[:-4].lower())
        try:
            with open(os.path.join(chemin_app, "Contents", "Info.plist"), "rb") as f:
                info = plistlib.load(f)
            if info.get("CFBundleIdentifier"):
                ids.add(str(info["CFBundleIdentifier"]).lower())
            for cle in ("CFBundleName", "CFBundleDisplayName", "CFBundleExecutable"):
                if info.get(cle):
                    noms.add(str(info[cle]).lower())
        except Exception:
            pass

    for dossier in ("/Applications", "/Applications/Utilities", "/System/Applications",
                    "/System/Applications/Utilities", os.path.join(HOME, "Applications")):
        try:
            entrees = os.listdir(dossier)
        except OSError:
            continue
        for n in entrees:
            chemin = os.path.join(dossier, n)
            if n.endswith(".app"):
                lire(chemin, n)
            elif not n.startswith(".") and os.path.isdir(chemin) and n != "Utilities":
                # Apps rangées dans un sous-dossier (ex. « Adobe Photoshop 2025/ »,
                # « Chrome Apps.localized/ »).
                try:
                    for m in os.listdir(chemin):
                        if m.endswith(".app"):
                            lire(os.path.join(chemin, m), m)
                except OSError:
                    pass
    return ids, noms


def _reperer_restes():
    """Dossiers de ~/Library qui appartiennent à des apps absentes."""
    ids, noms = _apps_installees()
    if not ids:
        return  # impossible de lire les apps : on ne devine pas
    def installe(nom):
        n = nom.lower()
        if n.startswith("com.apple.") or n.startswith("apple") or n in ids or n in noms:
            return True
        if n in EDITEURS_DOSSIERS:
            prefixes, mots = EDITEURS_DOSSIERS[n]
            if any(i.startswith(p) for i in ids for p in prefixes):
                return True
            if any(m in x for x in noms for m in mots):
                return True
        if any(i.startswith(n + ".") or n.startswith(i + ".") for i in ids):
            return True  # sous-composant d'une app installée (helper, extension…)
        if "." in n:
            return False
        return any(n in x or x in n for x in noms if len(x) > 3)

    def contient_app_installee(chemin):
        """Dossier éditeur inconnu dont un sous-dossier porte le nom d'une app installée."""
        try:
            sous = os.listdir(chemin)
        except OSError:
            return False
        for s in sous[:50]:
            s2 = s.lower()
            if len(s2) > 3 and any(s2 == x or (len(x) > 3 and (s2 in x or x in s2)) for x in noms):
                return True
        return False
    lib = os.path.join(HOME, "Library")
    for sous, par_id in (("Containers", True), ("Application Support", False), ("Caches", None)):
        dossier = os.path.join(lib, sous)
        try:
            entrees = os.listdir(dossier)
        except OSError:
            continue
        for n in entrees:
            chemin = os.path.join(dossier, n)
            if n.startswith(".") or chemin in regles.PROTEGES:
                continue
            if par_id and "." not in n:
                continue
            if sous == "Caches" and "." not in n:
                continue  # noms trop vagues dans Caches
            if sous == "Application Support" and n in ("CrashReporter", "MobileSync", "AddressBook",
                                                       "CallHistoryDB", "Knowledge", "FileProvider",
                                                       "CloudDocs", "iCloud", "DiskImages", "Dock"):
                continue
            taille = INDEX.get(chemin, [0])[0]
            if taille < 1024 * 1024 or installe(n):
                continue
            if "." not in n and contient_app_installee(chemin):
                continue
            if regles.classer(chemin)[0] == regles.ROUGE:
                continue
            A_TRIER[chemin] = "restes"
    # Sauvegardes iPhone et caches Apple
    sauv = os.path.join(lib, "Application Support", "MobileSync", "Backup")
    try:
        for n in os.listdir(sauv):
            A_TRIER[os.path.join(sauv, n)] = "iphone"
    except OSError:
        pass
    caches = os.path.join(lib, "Caches")
    try:
        for n in os.listdir(caches):
            c = os.path.join(caches, n)
            if n.startswith("com.apple.") and INDEX.get(c, [0])[0] >= 20 * 1024 * 1024 \
                    and n not in ("com.apple.bird", "com.apple.CloudKit"):
                A_TRIER[c] = "caches_apple"
    except OSError:
        pass


def _calculer_suggestions():
    """Dossiers « verts » les plus hauts dans l'arbre, de plus de 5 Mo."""
    res = []
    for chemin, (taille, _, nb, _) in list(INDEX.items()):
        if taille < 5 * 1024 * 1024:
            continue
        niveau, texte = regles.classer(chemin)
        if niveau != regles.VERT or chemin.startswith(HOME + "/.Trash"):
            continue
        parent = os.path.dirname(chemin)
        if regles.classer(parent)[0] == regles.VERT:
            continue  # le parent (ou son contenu) est déjà proposé
        if chemin in regles.PROTEGES:
            # On ne peut pas supprimer le dossier : proposer son contenu.
            try:
                for e in os.scandir(chemin):
                    if e.path in INDEX:
                        t = INDEX[e.path][0]
                    else:
                        try:
                            t = _taille(e.stat(follow_symlinks=False))[0]
                        except OSError:
                            continue
                    if t >= 1024 * 1024 and regles.nettoyage_rapide(e.path):
                        res.append({"chemin": e.path, "taille": t, "explication": texte})
            except OSError:
                pass
            continue
        if regles.nettoyage_rapide(chemin):
            res.append({"chemin": chemin, "taille": taille, "explication": texte})
    res.sort(key=lambda x: -x["taille"])
    return res[:400]


def lancer_scan(racine="/"):
    global GROS_FICHIERS, SUGGESTIONS
    with VERROU:
        if ETAT["statut"] == "en_cours":
            return False
        ETAT.update(statut="en_cours", debut=time.time(), fin=None, nb_fichiers=0,
                    nb_dossiers=0, octets=0, inaccessibles=0, chemin_courant=racine)
    INDEX.clear()
    del INACCESSIBLES[:]
    A_TRIER.clear()

    def travail():
        global GROS_FICHIERS, SUGGESTIONS
        gros = []
        sys.setrecursionlimit(10000)
        try:
            _scanner_dossier(racine, set(), gros)
        except Exception as exc:  # ne jamais laisser le scan bloqué « en cours »
            print("Erreur pendant le scan :", exc, flush=True)
        try:
            GROS_FICHIERS = sorted(gros, reverse=True)
            SUGGESTIONS = _calculer_suggestions()
            _reperer_restes()
        finally:
            with VERROU:
                ETAT["statut"] = "termine"
                ETAT["fin"] = time.time()
                ETAT["chemin_courant"] = ""

    threading.stack_size(64 * 1024 * 1024)  # pile large : le scan est récursif
    threading.Thread(target=travail, daemon=True).start()
    threading.stack_size(0)
    return True


# ----------------------------------------------------------- infos disque

def infos_disque():
    try:
        u = shutil.disk_usage("/System/Volumes/Data" if os.path.isdir("/System/Volumes/Data") else "/")
        return {"total": u.total, "utilise": u.total - u.free, "libre": u.free}
    except OSError:
        return {}


def instantanes_time_machine():
    try:
        out = subprocess.run(["tmutil", "listlocalsnapshots", "/"], capture_output=True,
                             text=True, timeout=10).stdout
        return [l.strip() for l in out.splitlines() if "com.apple" in l]
    except (OSError, subprocess.SubprocessError):
        return []


def element(chemin, st=None):
    try:
        st = st or os.lstat(chemin)
    except OSError:
        return None
    est_dossier = stat.S_ISDIR(st.st_mode)
    if est_dossier and chemin in INDEX:
        taille, icloud, nb, refuse = INDEX[chemin]
    else:
        taille, icloud = _taille(st)
        nb, refuse = (None, False)
        if est_dossier:
            taille = None  # pas encore scanné
    niveau, texte = regles.classer(chemin)
    ok, raison = regles.suppression_autorisee(chemin)
    return {
        "chemin": chemin,
        "nom": os.path.basename(chemin) or chemin,
        "dossier": est_dossier,
        "lien": stat.S_ISLNK(st.st_mode),
        "taille": taille,
        "icloud": icloud,
        "nb": nb,
        "refuse": refuse,
        "niveau": niveau,
        "explication": texte,
        "supprimable": ok,
        "raison": raison,
        "dans_icloud": chemin.startswith(HOME + "/Library/Mobile Documents")
        or chemin.startswith(HOME + "/Library/CloudStorage/iCloud"),
        "modifie": st.st_mtime,
    }


def lister(chemin):
    chemin = os.path.abspath(chemin)
    res = []
    try:
        with os.scandir(chemin) as it:
            for e in it:
                if e.path in IGNORES:
                    continue
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                el = element(e.path, st)
                if el:
                    res.append(el)
    except OSError as exc:
        return {"erreur": "Accès refusé : %s" % exc.strerror, "elements": []}
    res.sort(key=lambda x: -(x["taille"] or 0))
    return {"chemin": chemin, "parent": element(chemin), "elements": res[:3000],
            "tronque": len(res) > 3000}


def _mdls(chemin):
    """Infos Spotlight : type lisible, dernière ouverture, provenance."""
    try:
        import plistlib
        out = subprocess.run(["mdls", "-plist", "-", "-name", "kMDItemKind", "-name", "kMDItemLastUsedDate",
                              "-name", "kMDItemWhereFroms", "-name", "kMDItemDateAdded", chemin],
                             capture_output=True, timeout=10).stdout
        d = plistlib.loads(out) if out else {}
    except Exception:
        return {}
    res = {}
    if d.get("kMDItemKind"):
        res["type"] = d["kMDItemKind"]
    for cle, nom in (("kMDItemLastUsedDate", "ouvert"), ("kMDItemDateAdded", "ajoute")):
        if d.get(cle):
            try:
                res[nom] = d[cle].timestamp()
            except Exception:
                pass
    if d.get("kMDItemWhereFroms"):
        res["provenance"] = [str(x) for x in d["kMDItemWhereFroms"]][:2]
    return res


def emplacement(chemin, st):
    flags = getattr(st, "st_flags", 0)
    if flags & SF_DATALESS:
        return "Dans iCloud uniquement : ce fichier n'occupe pas de place sur le Mac."
    if chemin.startswith(HOME + "/Library/Mobile Documents") or chemin.startswith(HOME + "/Library/CloudStorage/iCloud"):
        return "iCloud Drive, avec une copie téléchargée sur le Mac (elle occupe de la place sur le disque)."
    if chemin.startswith(HOME + "/Library/CloudStorage/"):
        service = chemin[len(HOME + "/Library/CloudStorage/"):].split("/")[0].split("-")[0]
        return "Synchronisé avec %s, copie présente sur le Mac." % service
    if chemin.startswith("/System/Volumes/"):
        return "Volume système « %s » du disque interne." % chemin.split("/")[3]
    if chemin.startswith("/System"):
        return "Volume système scellé du disque interne (lecture seule)."
    return "Disque interne du Mac (Macintosh HD)."


def details(chemin):
    chemin = os.path.abspath(chemin)
    try:
        st = os.lstat(chemin)
    except OSError as exc:
        return {"erreur": "Introuvable : %s" % exc.strerror}
    el = element(chemin, st)
    el["role"] = regles.decrire(chemin, el["dossier"])
    el["emplacement"] = emplacement(chemin, st)
    el["cree"] = getattr(st, "st_birthtime", None)
    if chemin in A_TRIER:
        el["categorie"] = CATEGORIES[A_TRIER[chemin]][0]
        el["pourquoi"] = CATEGORIES[A_TRIER[chemin]][1]
    el.update(_mdls(chemin))
    return el


# --------------------------------------------------------- suppression

def _retirer_de_index(chemin, taille, icloud):
    if chemin in INDEX:
        for k in [k for k in INDEX if k == chemin or k.startswith(chemin + "/")]:
            del INDEX[k]
    p = os.path.dirname(chemin)
    while True:
        if p in INDEX:
            INDEX[p][0] = max(0, INDEX[p][0] - (taille or 0))
            INDEX[p][1] = max(0, INDEX[p][1] - (icloud or 0))
        if p == "/" or not p:
            break
        p = os.path.dirname(p)


def vers_corbeille(chemin):
    """Met à la Corbeille via le Finder (« Remettre » disponible)."""
    script = ['on run argv', 'tell application "Finder" to delete (POSIX file (item 1 of argv) as alias)',
              'end run']
    cmd = ["osascript"]
    for l in script:
        cmd += ["-e", l]
    erreur_finder = ""
    try:
        r = subprocess.run(cmd + [chemin], capture_output=True, text=True, timeout=120)
        if r.returncode == 0:
            return None
        erreur_finder = r.stderr.strip()
    except (OSError, subprocess.SubprocessError) as exc:
        erreur_finder = str(exc)
    # Repli : déplacement direct dans la Corbeille de l'utilisateur.
    try:
        corbeille = os.path.join(HOME, ".Trash")
        cible = os.path.join(corbeille, os.path.basename(chemin))
        n = 1
        while os.path.lexists(cible):
            base, ext = os.path.splitext(os.path.basename(chemin))
            cible = os.path.join(corbeille, "%s %d%s" % (base, n, ext))
            n += 1
        shutil.move(chemin, cible)
        return None
    except OSError as exc:
        return erreur_finder or str(exc)


def supprimer(chemins):
    resultats = []
    for c in chemins:
        c = os.path.abspath(c)
        if not os.path.lexists(c):
            resultats.append({"chemin": c, "ok": False, "message": "N'existe plus."})
            continue
        ok, raison = regles.suppression_autorisee(c)
        if not ok:
            resultats.append({"chemin": c, "ok": False, "message": raison})
            continue
        el = element(c) or {}
        if c.startswith(os.path.join(HOME, ".Trash") + "/"):
            resultats.append({"chemin": c, "ok": False,
                              "message": "Déjà dans la Corbeille : vide-la depuis le Finder."})
            continue
        err = vers_corbeille(c)
        if err:
            resultats.append({"chemin": c, "ok": False, "message": err})
        else:
            _retirer_de_index(c, el.get("taille"), el.get("icloud"))
            resultats.append({"chemin": c, "ok": True, "taille": el.get("taille") or 0})
    return resultats


def liberer_icloud(chemin):
    """Retire la copie locale d'un fichier iCloud, sans le supprimer du cloud."""
    r = subprocess.run(["brctl", "evict", chemin], capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        return {"ok": False, "message": (r.stderr or r.stdout).strip()
                or "Échec. Dans le Finder : clic droit > « Supprimer le téléchargement »."}
    return {"ok": True}


# ---------------------------------------------------------------- serveur

class Gestionnaire(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        data = json.dumps(obj).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _autorise(self):
        return secrets.compare_digest(self.headers.get("X-Jeton", ""), JETON)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/":
            if q.get("jeton", [""])[0] != JETON:
                self.send_error(403, "Lien invalide : relance l'outil.")
                return
            with open(os.path.join(ICI, "interface.html"), "rb") as f:
                html = f.read().replace(b"__JETON__", JETON.encode())
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return
        if not self._autorise():
            return self._json({"erreur": "non autorisé"}, 403)
        if u.path == "/api/etat":
            with VERROU:
                e = dict(ETAT)
            e["disque"] = infos_disque()
            e["home"] = HOME
            e["corbeille"] = INDEX.get(os.path.join(HOME, ".Trash"), [0])[0]
            e["inaccessibles_liste"] = INACCESSIBLES[:50]
            return self._json(e)
        if u.path == "/api/dossier":
            return self._json(lister(q.get("chemin", ["/"])[0]))
        if u.path == "/api/details":
            return self._json(details(q.get("chemin", ["/"])[0]))
        if u.path == "/api/gros":
            res = [element(p) for _, p in GROS_FICHIERS if os.path.lexists(p)]
            return self._json([r for r in res if r])
        if u.path == "/api/a_trier":
            groupes = {}
            for chemin, cat in list(A_TRIER.items()):
                if not os.path.lexists(chemin):
                    continue
                el = element(chemin)
                if el and el["supprimable"]:
                    groupes.setdefault(cat, []).append(el)
            res = []
            for cat, (titre, texte) in CATEGORIES.items():
                if cat in groupes:
                    l = sorted(groupes[cat], key=lambda e: -(e["taille"] or 0))
                    res.append({"titre": titre, "texte": texte, "elements": l[:300],
                                "total": sum(e["taille"] or 0 for e in l)})
            return self._json(res)
        if u.path == "/api/suggestions":
            res = []
            for s in SUGGESTIONS:
                if os.path.lexists(s["chemin"]):
                    el = element(s["chemin"])
                    if el:
                        res.append(el)
            return self._json(res)
        if u.path == "/api/instantanes":
            return self._json(instantanes_time_machine())
        return self._json({"erreur": "inconnu"}, 404)

    def do_POST(self):
        if not self._autorise():
            return self._json({"erreur": "non autorisé"}, 403)
        n = int(self.headers.get("Content-Length", "0") or 0)
        corps = json.loads(self.rfile.read(n) or b"{}")
        u = urlparse(self.path)
        if u.path == "/api/scanner":
            return self._json({"lance": lancer_scan(corps.get("racine", "/"))})
        if u.path == "/api/supprimer":
            return self._json(supprimer(corps.get("chemins", [])))
        if u.path == "/api/liberer":
            return self._json(liberer_icloud(corps.get("chemin", "")))
        if u.path == "/api/finder":
            subprocess.run(["open", "-R", corps.get("chemin", "")])
            return self._json({"ok": True})
        return self._json({"erreur": "inconnu"}, 404)


def main():
    port = PORT
    for essai in range(20):
        try:
            serveur = ThreadingHTTPServer(("127.0.0.1", port + essai), Gestionnaire)
            port = port + essai
            break
        except OSError:
            continue
    else:
        print("Impossible d'ouvrir un port local.")
        return
    url = "http://127.0.0.1:%d/?jeton=%s" % (port, JETON)
    print("Analyseur de stockage prêt : %s" % url, flush=True)
    print("Laisse cette fenêtre ouverte. Ctrl+C pour arrêter.")
    if "--sans-navigateur" not in sys.argv:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        serveur.serve_forever()
    except KeyboardInterrupt:
        print("\nArrêt.")


if __name__ == "__main__":
    main()
