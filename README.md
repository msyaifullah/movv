# movv

**Private file sharing between your own devices and the people you trust.**
Files are encrypted on your computer and go straight to the other device. No company, server
or relay can read them. A desktop app for **macOS, Windows and Linux**, and a command-line
tool, written in Rust.

![movv shared directory](docs/screenshots/directory.png)

> **Status: early software (0.1), not independently audited.** movv is built from standard,
> widely reviewed cryptography and its design is documented in full below and in
> [SECURITY.md](SECURITY.md). It has not yet had an outside security review. Use it, test it,
> and tell us what you find, but don't make it the only protection for data where a leak
> would cause serious harm.

**More:** [All features](FEATURES.md) · [Roadmap and our promise](ROADMAP.md) · [Security](SECURITY.md)

**On this page:** [What it does](#what-it-does) · [How your files are protected](#how-your-files-are-protected) ·
[What movv doesn't protect against](#what-movv-doesnt-protect-against) · [Check it yourself](#check-it-yourself) ·
[Install](#install) · [Using the app](#using-the-app) · [Command line](#command-line-tool) ·
[Build from source](#build-from-source) · [Report a security problem](#report-a-security-problem)

---

## What it does

- **Encrypted vault on each device.** Everything movv stores is encrypted with keys protected
  by your password.
- **Device to device.** Files go directly between devices, on the same Wi-Fi or across
  countries. When a direct path isn't possible, an encrypted relay passes packets it can't read.
- **You approve every device.** A new device is paired once, with a 6-digit code shown on the
  other screen. Devices you haven't paired with are refused.
- **Personal and shared directories.** Shared directories have one owner; members can view or
  edit. Your **My vault** directory never leaves your computer.
- **Signed files.** Every file version is signed by the device that wrote it, so nobody in
  between can change it or pretend to be its author.
- **12-word recovery phrase**, like a crypto wallet, in case you forget your password.
- **Optional Touch ID unlock** on Macs (signed builds), with your password always working.
- **Secrets editor.** Write `.env`, JSON, YAML and other text files inside the vault. `.env`
  values stay hidden until you reveal them, and copied values clear from the clipboard after 30 seconds.
- **Notifications and receipts.** See when your files are delivered, opened or saved.
- **Audit history.** Every pairing, share and transfer is recorded in a signed, tamper-evident log.

---

## How your files are protected

In one paragraph: your password, slowed down with **Argon2id**, unlocks a random **vault key**.
The vault key encrypts movv's records, which include a separate random key for **every file**.
Files are encrypted with **XChaCha20-Poly1305**, in 1 MiB pieces, so any change, reordering or
missing piece is caught. Devices prove who they are with **Ed25519** keys, pair with a short code
through **SPAKE2**, and talk over **TLS 1.3** with a **post-quantum hybrid** key exchange
(X25519 + ML-KEM-768). Nothing is ever stored or sent unencrypted.

```mermaid
flowchart LR
    PW[Your password] -->|Argon2id 256 MiB| PK[Password key]
    RP[12-word phrase] -->|Argon2id| RK[Phrase key]
    TID[Touch ID, optional] --> KK[Keychain key]
    PK -->|unwraps| DK[(Vault key)]
    RK -->|unwraps| DK
    KK -->|unwraps| DK
    DK -->|encrypts| ST[state.enc: device key, trusted devices, one key per file]
    DK -->|encrypts| AU[audit.log, signed + hash-chained]
    ST --> FK[File key] -->|XChaCha20-Poly1305, 1 MiB chunks| BL[blobs/]
```

### The algorithms, and where to find them in the code

| What | Algorithm | Settings | Code |
|---|---|---|---|
| Your password → key | Argon2id | 256 MiB memory, 3 passes, random salt | [src/crypto.rs](src/crypto.rs) `derive_key` |
| Encrypting everything on disk | XChaCha20-Poly1305 | 256-bit keys, 192-bit nonces | [src/crypto.rs](src/crypto.rs) `seal`, `ChunkWriter` |
| Large files | STREAM chunking | 1 MiB chunks; bound to file id, size and format | [src/crypto.rs](src/crypto.rs) `blob_aad` |
| File fingerprints, log chain | BLAKE3 | 256-bit | [src/vault.rs](src/vault.rs) |
| Device identity and signatures | Ed25519 | one key pair per device | via iroh |
| Pairing with a 6-digit code | SPAKE2 + HMAC-SHA256 confirmation | both device IDs bound in | [src/net.rs](src/net.rs) `PairHandler` |
| Network | QUIC, TLS 1.3, X25519MLKEM768 | new keys per connection | via iroh / rustls |
| Recovery phrase | BIP39 | 128 random bits, 12 words | [src/vault.rs](src/vault.rs) |
| Touch ID | macOS keychain, biometry required | this Mac only, never synced | [src/touchid.rs](src/touchid.rs) |

Libraries: RustCrypto (`argon2`, `chacha20poly1305`, `spake2`, `hmac`, `sha2`), `blake3`,
`iroh` (with `rustls`, `ring` and `ml-kem`), `bip39`, `zeroize`. movv has no home-made
cryptography: each primitive comes from these libraries, used through their standard interfaces.

### In plain words

- **On your disk:** without your password, phrase or Touch ID, the vault folder is unreadable.
  Each password guess costs about half a second of heavy computing.
- **On the network:** connections are encrypted end to end, and each side proves its identity.
  A relay or anyone in between sees only that two devices exchanged some data.
- **Pairing:** the 6-digit code never crosses the network. An attacker gets at most 5 guesses
  out of a million each time you open pairing, and only one pairing can run at a time.
- **Shared directories:** only the owner changes who's in a directory. Members check every
  file's signature and the sender's role before accepting it.
- **Interrupted transfers:** they resume where they stopped, re-encrypted under a fresh key, and
  nothing is shown until the whole file matches its signed fingerprint.
- **Old vaults:** vaults made by earlier versions still open, and are upgraded to the stronger
  password settings automatically, with a backup during the change.

The full design, including what each attacker can and can't learn, is in [SECURITY.md](SECURITY.md).

---

## What movv doesn't protect against

Being clear about limits matters as much as the features:

- **A compromised or unlocked computer.** While movv is unlocked, keys are in memory. Malware
  running as you can read your files. Lock movv when you step away (it also locks itself).
- **Copies others already have.** Removing someone stops future updates and asks their device to
  delete its copies. A modified app could keep them.
- **Decrypted copies you save** outside the vault, and anything you copy to the clipboard.
- **Weak passwords.** Use a long one; movv requires at least 12 characters.
- **Metadata:** file sizes and counts on disk, and when and how much data your devices exchange.
- **Pairing with an impostor.** Get the other person's device ID from them directly.

The complete list is in [SECURITY.md → What is not protected](SECURITY.md#what-is-not-protected).

---

## Check it yourself

You don't have to take any of this on trust.

- **Read the code.** The core is small: [src/crypto.rs](src/crypto.rs) (all encryption),
  [src/vault.rs](src/vault.rs) (storage, sharing, signatures, audit), [src/net.rs](src/net.rs)
  (pairing and transfers), [src/touchid.rs](src/touchid.rs).
- **Run the tests.** They include tampering with files, wrong keys, interrupted and changed
  transfers, old-format files, pairing limits and the post-quantum handshake:

  ```sh
  cargo test -p movv
  cargo clippy -p movv --all-targets -- -D warnings
  cargo audit
  tests/e2e.sh          # two devices on one machine: pairing, sharing, editing, refusals
  ```

  The same checks run on every push ([ci.yml](.github/workflows/ci.yml)), and releases are
  only built after they pass.
- **Check downloads.** Every release includes `SHA256SUMS` files; see [INSTALL.md](INSTALL.md).
- **Build it yourself** from this source ([below](#build-from-source)) instead of downloading.

---

## Install

Download the installer for your system from the
[Releases page](https://github.com/msyaifullah/movv/releases). [INSTALL.md](INSTALL.md) has
step-by-step instructions, including how to open test builds before they're signed, and how to
check the download.

Your vault is stored in `~/.movv` (macOS, Linux) or `%USERPROFILE%\.movv` (Windows).

---

## Using the app

### First start

Name this computer (for example "Ravi's MacBook") and choose a vault password of at least 12
characters.

![Save your recovery phrase](docs/screenshots/recovery-phrase.png)

Next you get your **12-word recovery phrase**. **Download** it, **Copy** it, or write it down,
and keep it somewhere safe. Anyone with these words can open your vault. You can also skip this
and set it up later in **Settings**.

**Forgot your password?** On the unlock screen choose **Forgot your password? Use your recovery
phrase**, enter the 12 words and pick a new password. Everything is still there.

### Pair with another device (once per device)

![Trusted devices](docs/screenshots/devices.png)

1. On **their** computer: **Trusted devices** → **Open pairing for 5 minutes**, and send you
   their device ID (there's a copy button). Get it from them directly.
2. On **your** computer: **Trusted devices** → paste their ID → **Send request**.
3. A 6-digit code appears on their screen, next to your device ID. They read the code to you.
4. Type it in and choose **Confirm and connect**.

From then on, both computers trust each other and reconnect automatically.

### Share files and folders

The window has three parts: your directories on the left, the items in the middle, and details
on the right.

1. Click **+** next to **Shared** → name it (for example "Family"). It stays on this computer
   until you share it.
2. **Share directory** → choose a trusted device → **View only** or **Can edit**.
3. **Add** → **Files…** or **A folder from this computer…**, or **New** → **Folder**.
4. Files are encrypted, then delivered when the other computer is online with movv running.
5. Click a file to see who added it, its signature check, which devices have it, and its activity.
6. To delete a directory: **⋯ → Delete directory** (the owner deletes it for everyone) or
   **Leave directory** (a member). **My vault** can't be deleted.

You only need to pair with a directory's owner. If two members haven't paired with each other,
the owner's movv passes files between them, and each file's signature shows it wasn't changed.

**Sharing from My vault:** select a file and click **Share**, or open a folder and click **Share
folder**. Send it to a new shared directory or one you have. movv makes a separate encrypted copy
with a new key, without writing it unencrypted to disk. Tick **Remove it afterwards** to move it.

Files you receive are kept for **7 days** and listed under **Received**. Choose **⋯ → Keep** to
keep one, or **Save a copy** for a decrypted copy outside the vault.

### Write and edit files (`.env`, config, notes, code)

![A .env file as variables](docs/screenshots/secrets.png)

1. **New** → **File** → choose a type (**Environment variables**, JSON, YAML, XML, Markdown,
   TOML, INI, or plain text) → **Create and edit**.
2. Save with **⌘S** (Mac) or **Ctrl+S** (Windows, Linux).

- The text is decrypted only in the app's memory and encrypted again when you save.
- `.env` files show their variables with values hidden until you reveal or copy one.
- Every save is a new version sent to the directory's members. If someone else saved first,
  movv tells you instead of overwriting their change.
- Viewers can read files but not change them.

### Notifications

![Notifications](docs/screenshots/notifications.png)

The bell shows unread notifications: a file you added was **delivered**, **opened**, or **saved
as a decrypted copy**; someone added or changed a shared file; a received file is about to be
removed; a device asked to connect. **Settings → Notifications** chooses what you're told about.
It also controls desktop alerts (file names are hidden by default) and **receipts**, the
signed notes your device sends when you open someone else's file. Turn receipts off and you
neither send nor see them.

### Activity

![Activity](docs/screenshots/audit.png)

Every pairing, share, file and refused connection is listed. The log is checked each time you
open it; **Verified** means nothing was changed or removed.

### Locking, Touch ID and background mode

![Settings](docs/screenshots/settings.png)

- The lock button locks the vault. It also locks itself after 15 minutes without activity
  (change this in **Settings → Security**). While locked, nothing can be read or received.
- **Unlock with Touch ID** (Mac, **Settings → Security**): turn on with your password. Your
  password keeps working. If fingerprints change, turn it on again. It needs a signed copy of
  movv (see [SIGNING.md](SIGNING.md)); test builds say it isn't available.
- Closing the window keeps movv in the **menu bar** (Mac) or **system tray** (Windows, Linux) so
  files keep arriving. **Start movv when I log in** starts it locked.

---

## Command-line tool

The same features without a window, for servers and scripts.

```sh
cargo build --release
cp target/release/movv /usr/local/bin/

movv init --name "Ravi's MacBook"     # create the vault; shows your 12-word recovery phrase
movv recover                          # forgot the password: enter the 12 words, set a new one
movv recovery-phrase                  # make a new phrase (the old one stops working)
movv id                               # this device's ID
movv serve --pairing                  # stay online and accept pairing for 5 minutes
movv pair <device-id>                 # ask another device to pair
movv mkdir Family                     # a directory, personal until you share it
movv share Family "Priya's laptop" --role editor
movv put Family ~/Pictures/trip.zip
movv put Family ~/Pictures/Trip2026 --to Photos   # a whole folder
movv copy "My vault" notes.md Family --move
movv sync                             # deliver now
movv ls Family
movv get Family trip.zip ~/Desktop/trip.zip       # save a decrypted copy
movv write Team .env < .env           # create or update a text file
movv cat Team .env                    # print it without saving a copy
movv keep Family trip.zip
movv rmdir Family --yes               # delete (owner) or leave (member)
movv audit
movv notifications
movv devices
movv untrust "Priya's laptop"
```

Only one program can open the vault at a time: close the desktop app before using the command
line on the same computer.

---

## Build from source

**1. Install the tools (once)**

- **macOS:** `xcode-select --install`, then Rust from https://rustup.rs and Node.js 18+ from https://nodejs.org.
- **Windows:** the [Visual Studio C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)
  ("Desktop development with C++"), then Rust from https://rustup.rs and Node.js 18+.
- **Linux (Ubuntu / Debian):**
  ```sh
  sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libayatana-appindicator3-dev build-essential
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
  ```
  and Node.js 18+.

**2. Run the app**

```sh
git clone https://github.com/msyaifullah/movv.git
cd movv/desktop
npm install
npm run dev
```

The first start compiles everything and takes a few minutes.

**3. Make an installer (optional)**

```sh
cd movv/desktop
npm run build        # output in target/release/bundle/
```

Or on GitHub: **Actions** → **desktop** → **Run workflow** builds all platforms as a draft
release. To sign the macOS and Windows installers, see [SIGNING.md](SIGNING.md).

### Project layout

```
src/crypto.rs        all encryption: Argon2id, XChaCha20-Poly1305, chunked files
src/vault.rs         the vault: storage, directories, roles, signatures, receipts, audit log
src/net.rs           pairing (SPAKE2) and transfers over iroh
src/touchid.rs       optional Touch ID unlock (macOS keychain)
src/main.rs          the movv command-line tool
desktop/ui/          the app's screens (HTML, CSS, JavaScript)
desktop/src-tauri/   the desktop app (Tauri 2)
tests/               multi-device tests on one machine
.cargo/audit.toml    reviewed dependency advisories, with reasons
FEATURES.md          everything movv does today
ROADMAP.md           what's next (free and paid) and our promise
CONTRIBUTING.md      branches, releases, reviews and security rules
AGENTS.md            rules for AI agents (CLAUDE.md points to it)
SECURITY.md          threat model, design, limits, reporting
INSTALL.md           installing and verifying downloads
SIGNING.md           signing installers (and enabling Touch ID)
LICENSE, NOTICE      the Apache 2.0 license and the credits forks must keep
TRADEMARKS.md        how the movv name and logo may be used
```

---

## Contributing

Changes are made by people and AI agents and reviewed by a person before they merge; every final
release needs a person's approval. The process, branches and security rules are in
[CONTRIBUTING.md](CONTRIBUTING.md); rules for AI agents are in [AGENTS.md](AGENTS.md).

## Report a security problem

Please don't open a public issue. Use **Security → Report a vulnerability** on this repository,
as described in [SECURITY.md](SECURITY.md#reporting-a-vulnerability).

## License

movv is open source under the [Apache License 2.0](LICENSE), copyright Masykuri Syaifullah.
You may use, change, share and sell it, as long as you keep the copyright and [NOTICE](NOTICE)
credits. The license doesn't cover the **movv** name or logo: forks are welcome under their own
name; see [TRADEMARKS.md](TRADEMARKS.md). Versions published before 0.1.0 were also offered
under the MIT license. The bundled IBM Plex fonts are under the
[SIL Open Font License](desktop/ui/fonts/OFL.txt).

## Roadmap

What's coming next, free and paid, is in [ROADMAP.md](ROADMAP.md), together with
**our promise**: no ads, no tracking, no account for sharing, and nothing free today ever
becomes paid. The full list of what movv does today is in [FEATURES.md](FEATURES.md).
