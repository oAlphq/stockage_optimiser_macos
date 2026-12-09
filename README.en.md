# Mac storage analyzer

*[Version française](README.md)*

A small local tool to see **everything** taking up space on your Mac (including caches and ~/Library), find out what can be deleted **safely**, and move it to the Trash.

> The interface is in French. The risk colors and the side panel make it usable anyway, and translations are welcome.

- No dependencies: one Python 3 script (Apple's bundled Python 3.9+) and a local web page.
- Nothing leaves your Mac: the server only listens on `127.0.0.1`.
- Every item gets a risk level and an explanation: what it is for, where it lives, and what happens if you delete it.

> ⚠️ **Warning.** This tool can delete files. It moves them to the Trash (recoverable until you empty it) and blocks system items, but **you are responsible for what you delete**. Make a Time Machine backup before a big cleanup. Provided "as is", without warranty (see [LICENSE](LICENSE)).

## Install

1. Download the repo (**Code > Download ZIP**) or clone it:
   ```
   git clone https://github.com/oAlphq/stockage_optimiser_macos.git ~/outil-stockage
   ```
   Keep it **outside iCloud** (e.g. `~/outil-stockage`, not in a synced Documents or Desktop).
2. **Full Disk Access**: System Settings > Privacy & Security > Full Disk Access > enable **Terminal**. Without it the tool cannot see Mail, Messages, Safari and several ~/Library folders.
3. If macOS offers to install the "command line developer tools" on first run, accept: that is what provides Python 3.

## Run

```
cd ~/outil-stockage
python3 stockage.py
```

The page opens in your browser. Keep the Terminal window open while using it; `Ctrl+C` to stop. To launch by double-click, run `chmod +x Lancer.command` once, then right-click > **Open** the first time.

## Risk levels

- 🟢 **Safe**: caches, logs, installers, build artifacts. Recreated automatically.
- 🟠 **Check first**: your files, app data, settings, iCloud. Deletable, but nothing will recreate them.
- 🔴 **System**: shown for information; deletion is **blocked**.

Rules live in [`regles.py`](regles.py) and are easy to adapt.

## Safety

- Scanning is **read-only**.
- Deletion goes through Finder, so "Put Back" works. Space is freed when you empty the Trash.
- Deleting an iCloud item deletes it **on all your devices**. Prefer "Libérer l'espace local" (free up local space, `brctl evict`).
- The server listens on `127.0.0.1` only, with a new secret token on each launch.

## License

[MIT](LICENSE)
