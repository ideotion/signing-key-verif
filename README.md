# EasyKeyzy

**Drop a file. Get one plain sentence: is it intact and authentic?**

Checking whether a file downloaded from the internet is exactly the file
the publisher intended — and not something tampered with along the way —
normally means opening a terminal, running a checksum tool, and knowing what
a PGP signature is. Almost nobody does it, because almost nobody has to.

EasyKeyzy does it for you. Drop a downloaded file onto the window, and it
looks for the evidence sitting right next to it — checksum files, digital
signatures — checks everything automatically, and tells you in one sentence
whether the file is safe to use.

It's a small, fast, free program. No installation, no account, no internet
connection required to use it, and it never sends anything anywhere.

## What it tells you

Every check ends in one of four answers:

- 🟢 **Intact and authentic** — a valid signature confirms who published this
  file, and its checksum matches exactly. This is the best outcome: the file
  is exactly what its publisher released.
- 🟡 **Intact, publisher not verified** — the file's checksum matches (it
  wasn't corrupted or truncated), but nothing confirms who actually published
  it. This is common and not necessarily alarming, but it's a notch below
  full confidence.
- 🔴 **Do not use this file** — something is wrong: a checksum doesn't match,
  or a signature is invalid. EasyKeyzy tells you exactly what failed and
  suggests re-downloading from the official source.
- ⚪ **Nothing verified yet** — you haven't dropped a file, or there's nothing
  nearby to check it against.

Behind that one sentence, an expandable details panel gives you everything
an expert would want: the exact algorithm, full checksums, signing key
fingerprints, and signature timestamps.

## What it can do

EasyKeyzy has five tabs across the top:

- **Verify** — the main screen. Drop one file; EasyKeyzy finds checksum
  files, signatures, and public keys sitting beside it automatically, and
  checks everything with one click.
- **Batch** — hash every file in a folder at once, or verify every entry in
  a checksum list against the files on disk.
- **Compare** — drop two files to find out if they're byte-for-byte
  identical.
- **Publish** — for developers: generate a standard checksum file for a set
  of files, and optionally sign it with your PGP key.
- **Settings** — language (English/Français), light/dark/system theme, and
  where EasyKeyzy keeps its one small settings file.

It runs on Windows, macOS, and Linux, speaks English and French, and never
needs to be installed — download the single executable for your platform
and run it.

## Getting it

Grab the executable for your operating system from the
[Releases](https://github.com/ideotion/Easy-Keyzy/releases) page. There's
nothing to install: just run it. It's fully portable — it keeps its
settings in a file next to itself when it can, so you can carry it on a USB
drive if you like.

## A note on trust

A matching checksum tells you a file is **intact** — nothing was corrupted
or altered from a specific reference value. A valid signature tells you
**who** signed it, and only as much as you trust that signing key. EasyKeyzy
is careful never to blur these two ideas together, and its details panel
always explains exactly what was checked and what it does and doesn't prove.

## Roadmap

Deliberately not in this first release, but worth naming so nobody wonders
if they were forgotten: verification history/export, keyserver or
web-key-directory lookups, trust-on-first-use alerts when a key changes,
AppImage signature checks, OS right-click integration, additional languages,
and packaged distribution (deb/rpm/Homebrew/winget). EasyKeyzy also never
makes a network connection of any kind — that's a permanent feature, not a
gap.

## Building from source

You'll need a recent stable [Rust toolchain](https://rustup.rs). On Linux,
you'll also need the GUI toolkit's development headers — on
Debian/Ubuntu:

```sh
sudo apt-get install build-essential pkg-config git curl \
    libxkbcommon-dev libwayland-dev libx11-dev libxcb-render0-dev \
    libxcb-shape0-dev libxcb-xfixes0-dev libgtk-3-dev
```

(Fedora and Arch users: install the equivalent `-devel`/no-suffix packages
for the same libraries.) Then:

```sh
git clone https://github.com/ideotion/Easy-Keyzy.git
cd Easy-Keyzy
cargo build --release
```

The binary is written to `target/release/easykeyzy` (or `easykeyzy.exe` on
Windows). To run the test suite:

```sh
cargo test
```

## License

EasyKeyzy is free software, licensed under the
[GNU General Public License v3](LICENSE) or (at your option) any later
version.

---

## En français

EasyKeyzy rend la vérification des logiciels téléchargés simple et
accessible. Déposez un fichier téléchargé sur la fenêtre : l'application
trouve automatiquement les preuves qui l'accompagnent — sommes de contrôle,
signatures numériques — vérifie tout, et répond en une phrase simple si le
fichier est intact et authentique.

Les réponses possibles :

- 🟢 **Intact et authentique** — une signature valide confirme l'éditeur, et
  la somme de contrôle correspond exactement.
- 🟡 **Intact, éditeur non vérifié** — la somme de contrôle correspond, mais
  rien ne confirme qui a publié le fichier.
- 🔴 **N'utilisez pas ce fichier** — une somme de contrôle ne correspond pas,
  ou une signature n'est pas valide. Retéléchargez depuis la source
  officielle.
- ⚪ **Rien n'a encore été vérifié**.

EasyKeyzy fonctionne sur Windows, macOS et Linux, ne nécessite aucune
installation, et ne se connecte jamais à Internet. Choisissez la langue
française dans l'onglet Réglages. Le programme est un logiciel libre,
distribué sous licence GNU GPL v3.
