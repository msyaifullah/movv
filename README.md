# movv

Secure peer-to-peer file sharing for family and teams, written in Rust.
A desktop app for **macOS, Windows and Linux**, plus a `movv` command-line tool.
Both use the same core.

![movv shared directory](docs/screenshots/directory.png)

- **Encrypted vault**: everything on disk is encrypted with a key from your password.
- **12-word recovery phrase**: like a crypto wallet. If you forget your password, the
  12 words open the vault and let you set a new one.
- **Direct device-to-device**: no server stores your files. Works on the same Wi-Fi
  and across countries (direct when possible, encrypted relay otherwise).
- **6-digit pairing**: a new device must be approved once with a code. After that it
  is trusted and can reconnect any time. Untrusted devices are refused.
- **Personal and shared directories, with folders**: shared directories have one owner;
  members are viewers or editors. Add single files or whole folders.
- **Share straight from My vault**: share a file or folder from your personal vault into a
  new or existing shared directory without exporting it. Or create a directory, keep it
  personal, and share it later.
- **Owner relay**: members don't all need to pair with each other. The owner passes files on,
  and every file is signed by its author, so a relay can't change or fake it.
- **Resumable transfers**: if a big transfer is interrupted, it continues where it stopped.
- **Runs in the background**: closing the window keeps movv in the menu bar (Mac) or system
  tray (Windows, Linux) so files keep arriving. Optional start at login.
- **Write and edit files in the app**: `.env`, JSON, YAML, XML, Markdown, TOML, INI and code,
  edited in memory and saved encrypted. Every save is a new version that syncs to members.
- **Secrets like a password manager**: a `.env` file shows as a list of variables, each hidden
  until you reveal it, with a copy button. Copied values are cleared from the clipboard after 30 seconds.
- **Notifications**: see when your files are delivered, opened or saved by others, when a shared
  file changes, and when a device asks to connect, in the app and as desktop alerts.
- **Temporary copies**: files you receive are deleted after 7 days unless you keep them.
- **Audit history**: every action is recorded in a signed, hash-chained, encrypted log.

See [SECURITY.md](SECURITY.md) for the security design and its limits.

---

## Download

Get the installer for macOS, Windows or Linux from the
[Releases page](https://github.com/msyaifullah/movv/releases). See [INSTALL.md](INSTALL.md)
for step-by-step install instructions, including how to open test builds before they're signed.

## Run the desktop app from source

### 1. Install the tools (once)

**macOS**

```sh
xcode-select --install
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Then install Node.js 18 or newer from https://nodejs.org.

**Windows**

1. Install the [Visual Studio C++ Build Tools](https://visualstudio.microsoft.com/visual-cpp-build-tools/)
   (choose "Desktop development with C++").
2. Install Rust from https://rustup.rs and Node.js from https://nodejs.org.
3. WebView2 is already included in Windows 10 and 11.

**Linux (Ubuntu / Debian)**

```sh
sudo apt install libwebkit2gtk-4.1-dev libgtk-3-dev librsvg2-dev libayatana-appindicator3-dev build-essential
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
```

Then install Node.js 18 or newer.

### 2. Open the app

```sh
git clone https://github.com/msyaifullah/movv.git
cd movv/desktop
npm install
npm run dev
```

The first start compiles everything and takes a few minutes. After that, the movv window opens.

### 3. Make an installer (optional)

```sh
cd movv/desktop
npm run build
```

The installer is created in `target/release/bundle/`:

| System | What you get |
|---|---|
| macOS | `macos/movv.app` and `dmg/movv_0.1.0_*.dmg` |
| Windows | `msi/movv_0.1.0_x64_en-US.msi` and `nsis/movv_0.1.0_x64-setup.exe` |
| Linux | `deb/movv_0.1.0_amd64.deb`, `appimage/…` and `rpm/…` |

Or build all three at once on GitHub: **Actions** tab → **desktop** → **Run workflow**.
The installers appear as a draft release under **Releases**.

Unsigned builds show a warning the first time you open them
(macOS: right-click the app → Open; Windows: More info → Run anyway).
To sign them for macOS and Windows, follow [SIGNING.md](SIGNING.md): add your certificates as
GitHub secrets and the workflow signs (and, on Mac, notarizes) every build.

---

## Using the app

### First start

Give the computer a name (for example "Ravi's MacBook") and choose a vault password
of at least 12 characters.

![Save your recovery phrase](docs/screenshots/recovery-phrase.png)

Next you get your **12-word recovery phrase**. **Download** it as a text file, **Copy** it,
or write it down, and keep it somewhere safe. Then tick **I saved my recovery phrase** and
**Continue**. You can skip this and set it up later in **Settings** (Home shows a reminder).

**Forgot your password?** On the unlock screen, choose **Forgot your password? Use your
recovery phrase**, type or paste the 12 words, and pick a new password. Your files,
trusted devices and shared directories are all still there.

**Settings → Recovery phrase → Make a new phrase** replaces it (it asks for your password).
The old phrase keeps working until you press Continue on the new one.

### Pair with another device (once per device)

![Trusted devices](docs/screenshots/devices.png)

1. On **their** computer: **Trusted devices** → **Open pairing for 5 minutes**,
   and send you their device ID (shown on the same screen, with a copy button).
2. On **your** computer: **Trusted devices** → paste their ID → **Send request**.
3. A 6-digit code appears on their screen. They read it to you.
4. Type it on your computer and click **Confirm and connect**.

Both computers now trust each other and reconnect automatically from then on.

### Share files and folders

The window has three parts: your vaults on the left (**All items**, **Received**, your
personal directories and your shared ones), the items in the middle, and details on the right.

1. Click **+** next to **Shared** in the sidebar → name it, for example "Family". It's personal
   (on this computer only) until you share it.
2. With the directory open: **Share directory** → choose a trusted device → **View only** or **Can edit**.
3. **Add** → **Files…** or **A folder from this computer…** (keeps everything inside it), or
   **New** → **Folder** to organise. Click a folder to open it; the path above the list takes you back up.
4. Files are encrypted, then delivered to members as soon as their computer is online with movv running.
5. To delete a directory, open it and choose **⋯ → Delete directory**. If it's shared and you
   own it, every member's copy is removed when their device next connects. If you're a member,
   it says **Leave directory**: your copies are removed and the owner is told. To delete a folder,
   open it and choose **⋯ → Delete folder** (this computer only). My vault can't be deleted.
6. Click a file to see its details: who added it, its signature check, which devices have it,
   who it's shared with, and its recent activity.

You only need to pair with the directory's owner. If two members haven't paired with each
other, the owner's movv passes files between them. Each file carries its author's signature,
so the other members can check it wasn't changed on the way. Big transfers that get cut off
continue from where they stopped the next time the devices connect.

#### Share something from My vault

![Share a folder from My vault](docs/screenshots/share-from-vault.png)

**My vault** always stays on this computer. To share something in it, select a file and click
**Share**, or open a folder and click **Share folder**:

- **A new shared directory**: name it and tick who gets it. movv creates the directory,
  copies the file or folder into it and sends it to those devices.
- **A directory I already have**: copy it into one of your directories. Its members get it.
- Tick **Remove it afterwards** to move it instead of copying.

movv makes a separate encrypted copy (new key) without ever writing it unencrypted to disk.
Editing one copy doesn't change the other. The same button works in any directory, for
example to save a shared file into My vault.

Files you receive are marked **Temporary · 7 days left** and listed under **Received**. Select one
and choose **⋯ → Keep** to hold on to it, or **Save a copy** for a decrypted copy outside the vault.

### Notifications

![Notifications](docs/screenshots/notifications.png)

The bell at the top of the sidebar shows how many notifications you haven't read. You're told when:

- a file you added is **delivered** to every device you share it with,
- someone **opens** a file you added, or **saves a decrypted copy** of it,
- someone adds a file or saves a new version in a shared directory,
- a received file is about to be removed (two days before),
- a device asks to connect, or a device you don't trust is refused.

Click one to go to the file (or to Trusted devices for pairing). Desktop alerts appear even while
movv runs in the menu bar or tray. **Settings → Notifications** chooses what you're told about,
can hide file names in alerts (so they never show on a lock screen), and controls **receipts**:
when you open or save someone's file, their movv is told. Receipts are signed, encrypted and go
only to the person who added the file, through the same trusted connection as files. Turn them
off and you won't send any, or see other people's.

### Write and edit files (env variables, config, notes, code)

1. In a directory: **New** → **File** → pick a type (**Environment variables**, JSON, YAML, XML,
   Markdown, TOML, INI, or plain text / code) → **Create and edit**.
2. Type in the editor and press **⌘S** (Mac) or **Ctrl+S** (Windows, Linux) to save.
3. Select a text file to see a preview, and click **Edit** (or **Open** if you can only view).

![A .env file as variables](docs/screenshots/secrets.png)

- **`.env` files as secrets**: selecting one lists its variables with values hidden. Reveal one
  with the eye, or copy it; copied values are cleared from the clipboard after 30 seconds.

- **Encrypted all the way**: the text is decrypted only in the app's memory and encrypted again
  when you save. It is never written to disk unencrypted.
- **Hide values**: `.env` files open with values hidden (`API_KEY=••••••`), so nobody looking
  at your screen sees them. Click **Show values** to edit.
- **Checks as you type**: JSON and XML syntax errors, `.env` lines that aren't `KEY=value`,
  keys defined twice, and tabs in YAML are flagged under the editor.
- **Versions**: every save is a new version (`v2`, `v3` …) and is sent to the directory's
  members. If someone else saved a newer version while you were editing, movv tells you and
  won't overwrite their change. Open the latest version, then apply your edit again.
- **View-only members** can read files but not change them.

### Activity (audit history)

![Activity](docs/screenshots/audit.png)

Every pairing, share, file and refused connection is listed. The log is checked each
time you open it; **Verified** means nothing was changed or deleted.

### Lock, background mode and settings

![Settings](docs/screenshots/settings.png)

- The lock button at the bottom of the sidebar locks the vault. It also locks itself after a period without activity
  (15 minutes by default; choose 5 minutes to 4 hours, or never, in **Settings**).
  While locked, nothing can be read and movv can't receive files.
- Closing the window keeps movv running in the **menu bar** (Mac) or **system tray**
  (Windows, Linux). Its menu has **Open movv**, **Lock vault** and **Quit movv**.
  Turn this off in Settings if you prefer closing to quit.
- **Start movv when I log in** (Settings) starts it in the menu bar or tray. You still unlock it.

---

## Command-line tool (optional)

The same features without the window, for servers or scripts.

```sh
cargo build --release
cp target/release/movv /usr/local/bin/

movv init --name "Ravi's MacBook"     # create the vault; prints your 12-word recovery phrase
movv recover                          # forgot the password: enter the 12 words, set a new one
movv recovery-phrase                  # make a new phrase (the old one stops working)
movv id                               # this device's ID
movv serve --pairing                  # stay online, accept pairing for 5 minutes
movv pair <device-id>                 # ask another device to pair
movv mkdir Family                     # personal until you share it
movv rmdir Family --yes               # delete (owner: for everyone) or leave a directory
movv rmfolder Family Photos/Old       # delete a folder from this device
movv copy "My vault" Trip Family      # copy a folder (or file) from My vault into Family
movv copy "My vault" notes.md Family --move
movv share Family "Priya's laptop" --role editor
movv put Family ~/Pictures/trip.zip
movv put Family ~/Pictures/Trip2026 --to Photos   # a whole folder, into Family/Photos
movv mkfolder Family Docs/Tax
movv ls Family Photos/Trip2026
movv sync                             # deliver now
movv ls Family
movv get Family trip.zip ~/Desktop/trip.zip
movv write Team .env < .env           # create or update a text file from a file or pipe
movv cat Team .env                    # print it without saving a decrypted copy
movv keep Family trip.zip
movv audit
movv notifications                    # files opened, saved, delivered, changed …
movv devices
movv untrust "Priya's laptop"
```

Only one program can have the vault open at a time: close the desktop app before using
the command line on the same computer.

---

## Project layout

```
src/                 core: crypto, vault, pairing, transfers, audit (Rust library)
src/main.rs          the movv command-line tool
desktop/ui/          the app's screens (HTML, CSS, JS)
desktop/src-tauri/   the desktop app (Tauri 2): commands, tray, settings
tests/               two- and three-device tests on one machine
SECURITY.md          security design and known limits
SIGNING.md           how to sign the macOS and Windows installers
```

## Tests

```sh
cargo test --release -p movv   # crypto, vault, roles, expiry, audit tamper tests
tests/e2e.sh                   # two-device pairing, transfer and .env editing on one machine
tests/e2e-relay.sh             # three devices: owner relay, folders, interrupted transfer resuming
```

## Roadmap

In 0.1: encrypted vault with a 12-word recovery phrase, 6-digit pairing, personal and shared
directories with folders, sharing from My vault, owner relay with signed files, resumable
transfers, in-app text editor, menu bar / tray mode, signed-installer support, audit history,
three-pane design, `.env` secrets view with clipboard clearing, notifications with signed receipts.

1. Keychain / Windows Credential Manager option for unlocking
2. Move and rename files and folders, synced to members
3. Show transfer progress in the app
4. Automatic updates (signed)
5. External security audit before wider use
