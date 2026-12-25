# movv features

Everything here is in movv today (version 0.1), and **all of it is free**.
What's planned next is in [ROADMAP.md](ROADMAP.md). How each part is protected is in
[SECURITY.md](SECURITY.md).

**Platforms:** desktop app for macOS (Apple Silicon and Intel), Windows and Linux (.deb, .rpm),
plus the `movv` command-line tool. No mobile apps yet.

---

## Vault and encryption

- **Encrypted vault on each device**: every file, name and setting is encrypted before it's
  written to disk.
- **Password unlock**: at least 12 characters, protected with Argon2id (256 MiB).
- **12-word recovery phrase**: resets a forgotten password. Download it, copy it or write it down.
- **Touch ID unlock** (macOS, optional): needs a signed copy of movv. Your password always works.
- **Auto-lock** after 5 minutes to 4 hours of inactivity (15 minutes by default), or never.
- **Old vaults upgrade themselves** to stronger settings the next time you unlock them.
- **No account, no sign-up, no tracking.** movv sends no analytics.

## Devices and pairing

- **Pair with a 6-digit code**: the other device opens pairing for 5 minutes and reads you
  the code. After that the two devices trust each other and reconnect automatically.
- **Device IDs**: every device has a public ID you can copy and share.
- **Refuses strangers**: devices you haven't paired with are turned away and logged.
- **Remove a device** at any time; it needs a new code to connect again.

## Sharing

- **Direct device to device**: on the same Wi-Fi or across countries. When a direct path isn't
  possible, an encrypted relay passes along data it can't read.
- **My vault**: your personal space. It never leaves your computer.
- **Personal and shared directories**: a directory stays personal until you share it.
- **Roles**: each shared directory has one owner; members are **viewers** or **editors**.
- **Folders**: create folders, or add a whole folder from your computer (up to 10,000 files).
- **Share from My vault**: copy or move a file or folder into a new or existing shared
  directory, re-encrypted, never written unencrypted to disk.
- **Owner relay**: members only need to pair with the owner. The owner's movv passes files on.
- **Signed files**: every version is signed by its author, so nobody in between can change it.
- **Resumable transfers**: big transfers continue where they stopped.
- **Files up to 20 GB** by default.
- **Temporary copies**: received files are kept 7 days unless you choose **Keep**.
- **Save a copy**: export a decrypted copy anywhere on your computer.
- **Deletes sync**: in a shared directory, an owner or editor who deletes a file or folder deletes
  it for every member. Viewers can only remove their own temporary copies.
- **Delete or leave**: owners delete a directory for everyone; members leave it.
- **Folders sync too**, empty ones included, so every member sees the same structure.
- **Pairing again catches up**: a device you pair with again gets what it missed.
- **Sends in the background**: every device is tried at the same time, new items go out within
  seconds, and one file that can't be sent never holds up the rest.

## Writing and secrets

- **Built-in editor** for `.env`, JSON, YAML, XML, Markdown, TOML, INI and plain text or code
  (up to 5 MB per file). Text is decrypted only in memory.
- **`.env` as secrets**: variables listed with values hidden until you reveal them.
- **Clipboard clearing**: copied values are removed from the clipboard after 30 seconds.
- **Checks as you type**: JSON and XML errors, bad `.env` lines, duplicate keys, tabs in YAML.
- **Versions**: every save is a new version sent to members. movv won't overwrite someone
  else's newer change.

## Notifications and history

- **Notifications** when your files are delivered, opened or saved, a shared file changes, a
  received file is about to be removed, or a device asks to connect.
- **Desktop alerts**, with file names hidden by default.
- **Receipts**: signed notes sent when you open or save someone's file. You can turn them off
  (then you neither send nor see them). At most one per file and kind per hour.
- **Activity log**: every pairing, share, file and refusal, encrypted, signed and hash-chained,
  so changes or deletions are detected.

## Running in the background

- **Menu bar (Mac) or system tray (Windows, Linux)**: closing the window keeps movv receiving.
- **Start at login**, locked until you unlock it.

## Command-line tool

`init`, `recover`, `recovery-phrase`, `password`, `id`, `serve`, `pair`, `devices`, `untrust`,
`dirs`, `mkdir`, `ls`, `mkfolder`, `share`, `unshare`, `put`, `get`, `cat`, `write`, `copy`,
`keep`, `rm`, `rmdir`, `rmfolder`, `sync`, `notifications`, `audit`, `gc`.
Run `movv --help` for details.

## Open and checkable

- **Open source** under Apache-2.0. Forks are welcome under their own name ([TRADEMARKS.md](TRADEMARKS.md)).
- **Tests, lints and a dependency vulnerability check** run on every change.
- **Release checksums** (`SHA256SUMS`) for every download.
