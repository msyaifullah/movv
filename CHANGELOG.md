# Changelog

What changed in each movv release. Test builds (`-rc.N`) lead up to each release.

## 0.1.0 (unreleased)

The first release. movv is early software and has not been independently audited; see
[SECURITY.md](SECURITY.md) for what it protects and what it doesn't.

### What's in it
- Encrypted vault on each device, unlocked with a password (Argon2id, 256 MiB), a 12-word
  recovery phrase, or Touch ID on signed Mac builds.
- Pairing with a 6-digit code (SPAKE2), and direct, encrypted device-to-device transfers
  (QUIC + TLS 1.3 with post-quantum hybrid key exchange).
- Personal and shared directories with owner, editor and viewer roles, folders (empty ones
  included), signed file versions, and resumable transfers.
- Secrets editor for `.env`, JSON, YAML and other text files, with clipboard clearing.
- Notifications, signed receipts and a tamper-evident activity log.
- Desktop app for macOS, Windows and Linux, plus the `movv` command-line tool.

### Since the last test build (rc.5)
- **Deletes sync**: deleting a file or folder in a shared directory you can edit removes it for
  every member. Older copies arriving late can't bring it back.
- **Sharing**: files by someone later removed or made a viewer still reach new members; pairing
  again with a device sends it what it missed; empty folders reach members.
- **Moving out of a shared directory** now removes the file for every member, like a delete;
  before, they kept it.
- **No more freezes**: sending, adding files, copying and moving between directories, saving
  copies and resuming transfers no longer lock the app; every device is sent to at the same time, in the background, within seconds.
  One file that can't be sent no longer holds up the rest.
- **Crypto libraries upgraded** together (argon2 0.6, chacha20poly1305 0.11, hmac 0.13, sha2 0.11,
  rand 0.10, bip39 3), with tests proving vaults from earlier builds still open and older
  devices can still pair.

### Upgrading from a test build
Vaults from earlier test builds open as before. Every device in a shared directory needs this
version for deletes to sync.
