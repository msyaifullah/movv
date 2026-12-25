# Installing movv

Download the file for your computer from the
[Releases page](https://github.com/msyaifullah/movv/releases). Releases marked
**Pre-release** (like `v0.1.0-rc.1`) are test builds.

| System | File |
|---|---|
| macOS, Apple Silicon (M1–M4) | `movv-…-macos-apple-silicon.zip` (signed releases also have `movv_…_aarch64.dmg`) |
| macOS, Intel | `movv-…-macos-intel.zip` (signed releases also have `movv_…_x64.dmg`) |
| Windows 10 and 11 | `movv_…_x64-setup.exe` (or `.msi`), or `movv-…-windows.zip` (no install) |
| Linux | `.deb` (Ubuntu, Debian) or `.rpm` (Fedora) |

Which Mac? Apple menu → **About This Mac**. "Chip: Apple M…" means Apple Silicon.

Every device you share with needs the same version or newer.

## Check the download first

Each release has a `SHA256SUMS-<system>.txt` file. Compare it with your download:

```sh
shasum -a 256 movv-v0.1.0-rc.4-macos-apple-silicon.zip   # macOS, Linux
```

```powershell
Get-FileHash .\movv_0.1.0_x64-setup.exe     # Windows
```

The long number must match the one in the file. If it doesn't, don't install it.

## macOS (test builds, before signing)

Test builds aren't signed by Apple yet, so macOS blocks them with "movv can't be opened"
or "is damaged". This removes the download block for movv only:

1. Unzip the **.zip** (double-click it). Test builds have no DMG; signed releases do.
2. Drag **movv** into the **Applications** folder.
3. Open **Terminal** (Applications → Utilities) and run:

   ```sh
   xattr -dr com.apple.quarantine "/Applications/movv.app"
   ```

4. Open **movv** from Applications.

Do step 3 only for a movv you downloaded from the Releases page above and checked. It tells
macOS to trust this one app, so never run it on apps from places you don't know.

When releases are signed and notarized (see [SIGNING.md](SIGNING.md)), step 3 isn't needed.

## Windows (test builds, before signing)

**Installer:** run `movv_…_x64-setup.exe`. If **Windows protected your PC** appears, click
**More info → Run anyway**.

**Zip (no install):** right-click `movv-…-windows.zip` → **Properties** → tick **Unblock** →
OK. Then extract it and run `movv.exe`.

## Linux

```sh
sudo apt install ./movv_0.1.0_amd64.deb         # Ubuntu, Debian
sudo dnf install ./movv-0.1.0-1.x86_64.rpm      # Fedora
```

The tray icon needs desktop support. On GNOME, install the "AppIndicator and KStatusNotifierItem
Support" extension. Without it, closing the window quits movv.

## First start

1. Name your computer and choose a vault password (at least 12 characters). There's no recovery.
2. If your computer asks, allow movv to accept incoming connections and to find devices on your network.
3. Pair with family: **Trusted devices** → one side clicks **Open pairing**, the other pastes
   that device's ID and clicks **Send request**, then types the 6-digit code it shows.

## Uninstall

- **macOS:** drag movv from Applications to the Bin. Your vault is in `~/.movv`.
- **Windows:** Settings → Apps → movv → Uninstall. Your vault is in `%USERPROFILE%\.movv`.
- **Linux:** `sudo apt remove movv`. Your vault is in `~/.movv`.

Deleting the vault folder deletes your files and trusted devices for good.
