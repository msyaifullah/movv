# movv security

This document explains how movv protects your files, what it does **not** protect against,
and how to report a problem. It describes the code in this repository as it is today; each
claim points to the file where you can check it.

> **Status: early software, not independently audited.** movv uses standard, widely reviewed
> cryptography from established Rust libraries and invents none of its own. But no outside
> security firm has reviewed this code yet, and some of the libraries it depends on haven't
> been audited either (listed below). Please don't rely on movv alone for data where a leak
> would cause serious harm.

Contents: [Threat model](#threat-model) · [Cryptography used](#cryptography-used) ·
[How each part works](#how-each-part-works) · [What an attacker can learn](#what-an-attacker-can-learn) ·
[What is not protected](#what-is-not-protected) · [Dependencies and checks](#dependencies-and-checks) ·
[Reporting a vulnerability](#reporting-a-vulnerability)

---

## Threat model

**What movv is for:** keeping files private on your own computers and while they travel
between devices you have chosen to trust, without any server that can read them.

**Who movv is designed to defend against**

| Attacker | Assumed ability |
|---|---|
| Someone on the network (Wi-Fi, ISP, the internet) | Can read, change, drop, replay and inject packets |
| A relay or discovery server (n0's public servers, or your own) | Sees every packet it forwards; may be malicious |
| A device that isn't paired with you | Can connect to you and send anything |
| A member of a shared directory | Behaves honestly only as far as their role allows; may try to exceed it |
| Someone who gets your computer while movv is **locked** | Can copy every file on the disk, try passwords offline, and replace files |
| A future attacker with a quantum computer | Recorded traffic today, decrypts later |

**What movv assumes**

- Your computer's operating system, and the person using it while movv is unlocked, are not
  compromised. Malware running as you while the vault is unlocked can read what you can read.
- The device IDs you pair with belong to the people you think they do. You check this when you
  pair (see [Pairing](#pairing)).
- The operating system's random number generator works.
- The cryptographic libraries listed below are correct.

---

## Cryptography used

movv uses only these primitives, from these libraries. Versions are the ones in `Cargo.lock`.

| Purpose | Algorithm | Library | Settings |
|---|---|---|---|
| Password → key, phrase → key | **Argon2id** (v1.3) | `argon2` 0.5.3 (RustCrypto) | 256 MiB memory, 3 passes, 1 lane, random 16-byte salt per key |
| Encrypting everything stored | **XChaCha20-Poly1305** (AEAD) | `chacha20poly1305` 0.10.1 (RustCrypto) | 256-bit keys, 192-bit nonces |
| Large files in pieces | **STREAM** construction over XChaCha20-Poly1305 | same | 1 MiB chunks; nonce = 19-byte random prefix ‖ 32-bit counter ‖ last-chunk flag |
| File integrity, audit hash chain | **BLAKE3** | `blake3` 1.8.9 | 256-bit output |
| Device identity, file and receipt signatures | **Ed25519** | via `iroh` 1.7.0 (`ed25519-dalek` 3.0) | one key pair per device |
| Pairing with a 6-digit code | **SPAKE2** (RFC 9382), Ed25519 group | `spake2` 0.4.0 (RustCrypto) | both device IDs bound in as identities |
| Pairing key confirmation | **HMAC-SHA256** | `hmac` 0.12, `sha2` 0.10 | both directions, constant-time compare |
| Network connections | **QUIC + TLS 1.3**, key exchange **X25519MLKEM768** (hybrid post-quantum) | `iroh` 1.7.0 → `noq` 1.7.0 → `rustls` 0.23.49 with `ring`; ML-KEM from `ml-kem` 0.3.8 | peers authenticated by their Ed25519 device keys |
| Recovery phrase | **BIP39** English word list | `bip39` 2.2.2 | 128 random bits + 4-bit checksum = 12 words |
| Wiping secrets from memory | — | `zeroize` 1.9.2 | keys and plaintext buffers zeroed when dropped |

There is one cipher (XChaCha20-Poly1305) and one password hash (Argon2id). movv has no custom
cryptography: every primitive comes from the libraries above, used through their normal APIs.

---

## How each part works

### Keys and where they live

```
your password ──Argon2id──► password key ─┐
12-word phrase ─Argon2id──► phrase key ───┼─ each unwraps ─► vault data key (random, 256-bit)
Touch ID (macOS, optional) ► keychain key ┘                        │
                                                                   ├─ encrypts state.enc:
                                                                   │    device identity key (Ed25519),
                                                                   │    trusted devices, directories,
                                                                   │    one random key per file version
                                                                   └─ encrypts every audit log entry
each file key ─► encrypts that file's blob in blobs/
```

All of this lives in the vault folder: `~/.movv` on macOS and Linux,
`%USERPROFILE%\.movv` on Windows. The folder is created with permissions 0700, files 0600.

| File | Contents | Protected by |
|---|---|---|
| `vault.json` | Argon2id settings and salts; the data key wrapped by the password key, by the phrase key, and (if on) by the Touch ID key | Argon2id + XChaCha20-Poly1305 |
| `state.enc` | Device identity key, trusted devices, directories, members, per-file keys, notifications | XChaCha20-Poly1305 under the data key |
| `blobs/<id>` | One encrypted file version | its own random key |
| `audit.log` | One line per event | each line encrypted, BLAKE3 hash-chained, Ed25519-signed |

- **Keys are created** from the operating system's secure random source
  (`crypto::random_key`, [src/crypto.rs](src/crypto.rs)).
- **Every file version gets a new random key** (`add_file`, `write_blob`, `copy_one` in
  [src/vault.rs](src/vault.rs)). Copying a file to another directory re-encrypts it under a new
  key and id.
- **Keys are wiped** from memory when no longer used: key types are `Zeroizing`, and keys kept
  as text inside the state use `KeyHex`, which zeroes itself when dropped (every copy) and
  never prints its value in logs or debug output.
- **Locking** (or the auto-lock timer) drops the vault, which wipes these keys and stops the
  network service.
- **Deleting** a file removes its key from the state and deletes the blob. Without the key the
  blob can't be decrypted, even from a backup of the blobs folder alone.

### Password and Argon2id

- New vaults use **Argon2id with 256 MiB of memory and 3 passes**. That takes about half a
  second on a 2-core machine, so each password guess costs an attacker the same.
- Vaults made with earlier versions (64 MiB) still open. The first time you unlock one, movv
  re-wraps the data key with the current settings: it copies `vault.json` to `vault.json.bak`,
  writes the new header, checks it opens, then deletes the backup, which still holds the weaker
  wrap. If anything fails, the backup is restored and the old settings keep working. The audit
  log records `kdf_upgraded`.
- The recovery-phrase wrap is upgraded the same way the next time the phrase is used (movv
  never stores the phrase, so it can't upgrade it sooner). The phrase holds 128 random bits,
  so it can't be guessed whatever the Argon2id settings.
- Passwords must be at least 12 characters. Settings below 19 MiB or 2 passes are refused.

### Stored files (`blobs/`)

- Each blob: a 19-byte random prefix, then 1 MiB chunks, each sealed with XChaCha20-Poly1305.
  A chunk's nonce is the prefix, the chunk number and a flag marking the last chunk, so
  **changing, swapping, removing or cutting off chunks is detected** when the file is read.
- Every chunk is also bound to **associated data**. Since format 2 that is the label
  `movv-blob-v2`, the file id and the file size, so a blob can't be passed off as another file
  or as a different size. Files written before format 2 (associated data = file id only) are
  marked format 1 and still open unchanged. Unknown formats are refused.
- Files are written to a temporary name and renamed into place only when complete, so a crash
  never leaves a half-written file that looks finished.

### Files arriving from other devices

1. Before any data flows, the receiver checks the offer: the author's Ed25519 signature over the
   directory, file id, folder, name, size, BLAKE3 hash, version and author; that the author is
   an editor or owner in its own copy of the member list; and that the sender is the author or
   the directory owner.
2. Data is encrypted as it arrives into `blobs/<id>.recv`, under a new random key.
3. At the end, the BLAKE3 hash of everything received must match the signed hash. Only then is
   the file moved into place and shown. On a mismatch, the partial file is deleted.
   **Unverified or partial data is never shown as a file.**

**Resuming an interrupted transfer.** The chunks already received are first checked, then
re-encrypted under a **new key and a new prefix**, and only then does the transfer continue.
So no key and nonce pair is ever used twice, even if the sender sends different bytes the
second time or the app stopped right after writing the last chunk. If the stored part doesn't
verify, the transfer starts over from the beginning. Unfinished transfers are deleted after 7 days.

### Pairing

1. The device being asked opens pairing (**Open pairing for 5 minutes**, or
   `movv serve --pairing`).
2. The requester connects to it **by device ID**. That ID is the other device's Ed25519 public
   key, and TLS proves the connection really ends at that key.
3. The receiving device shows a fresh random 6-digit code and the requester's ID. Both run
   **SPAKE2** using the code, with both device IDs built in, and then prove to each other with
   HMAC-SHA256 that they got the same key. The code never crosses the network, so watching the
   pairing doesn't help anyone guess it.
4. **Guessing limits:** only one pairing session runs at a time; each code allows 3 tries; after
   5 wrong codes in total the window closes. An online attacker gets at most 5 guesses out of a
   million each time you open pairing.

**Man-in-the-middle.** An attacker would have to both sit between the devices and know the code
shown on the screen of the device being asked. Swapping device IDs doesn't help: TLS ties each
connection to the real key, and SPAKE2 includes both keys. What you must do: get the other
person's device ID from them directly (in person, or a channel you trust) and check that the ID
shown with the code is the one you expect.

### Connections between devices

- Every connection is **QUIC with TLS 1.3**. Each side proves it holds the Ed25519 key for its
  device ID. Transfers from any device you haven't paired with are refused before any data is
  read, and the refusal is logged.
- The key exchange is **X25519MLKEM768**: classic X25519 combined with ML-KEM-768 (FIPS 203).
  Recorded traffic stays private unless an attacker breaks *both*. This is iroh's default; movv
  doesn't change it, and the test `connections_negotiate_hybrid_post_quantum_key_exchange` in
  [src/net.rs](src/net.rs) fails if a dependency update ever drops it.
- Keys are new for every connection (**forward secrecy**): stealing a device key later doesn't
  decrypt traffic recorded earlier.
- Device signatures (Ed25519) are not post-quantum. A future quantum computer could forge them,
  but not decrypt traffic recorded today.

### Shared directories, roles and the owner relay

- A shared directory has one owner. Only the owner changes members and roles, and devices accept
  member lists only from the owner. Editors can add and change files; viewers can only receive.
- The owner can pass files between members who haven't paired with each other. Files are signed
  by their author, so the owner **can't change a file, rename it, or claim someone else wrote it**.
  Other members can't relay at all.
- If an editor is later removed or made a viewer, the owner records them as a **former editor** and
  tells members. The owner may still pass on files they wrote while they could edit; files signed
  by anyone who was never an editor are refused.
- **Deletes** in a shared directory are signed by the owner or editor who made them, like file
  versions, and checked the same way. A delete removes only that version or older, so a newer edit
  made at the same time survives. Each device remembers deletions for 90 days, so an older copy
  arriving late can't bring a deleted file back. Viewers' deletes stay on their own device.
- Personal directories never leave the device.
- Names from other devices are checked so they can't contain `/`, `..` or control characters
  and escape the vault folder.

### Recovery phrase

- 16 random bytes from the operating system, shown as 12 BIP39 words. The checksum catches typos.
- The phrase wraps a second copy of the data key in `vault.json`. The phrase itself is never stored.
- Recovering opens the vault, sets a new password, turns Touch ID off (it can be turned on again),
  and records `vault_recovered`.
- **Download** writes the words to a plain text file you choose (0600 on macOS and Linux).
  **Copy** puts them on the clipboard. Either way, whoever gets the words can open the vault.

### Touch ID unlock (macOS, optional)

- Off by default. Turning it on asks for your password.
- A random 256-bit key goes into the macOS keychain with access control **BiometryCurrentSet**
  and **WhenPasscodeSetThisDeviceOnly**: reading it needs a Touch ID match on this Mac every
  time, it never syncs to iCloud or moves to another Mac, and macOS deletes it if fingerprints
  are added or removed or the Mac's passcode is turned off. That key wraps a third copy of the
  data key in `vault.json`.
- **Your password always works.** Turning Touch ID off deletes the keychain item and the wrapped
  copy.
- Anyone whose fingerprint is enrolled on that Mac can unlock the vault there.
- This needs the macOS **data-protection keychain**, which Apple only gives to apps signed with a
  Developer ID and an embedded provisioning profile (see [SIGNING.md](SIGNING.md)). Test builds
  are ad-hoc signed, so there movv says Touch ID isn't available.
- The code is in [src/touchid.rs](src/touchid.rs). It hasn't been tested on a signed build yet.

### Receipts and notifications

- When you open or save a decrypted copy of someone else's file, your device sends them a small
  **receipt** (file, "opened" or "saved", time), signed with your device key and sent over the
  same encrypted connection as files. At most one per file and kind per hour.
- Receipts can be turned off in Settings. Then you send none and see none. A modified client
  could stay silent: a receipt only shows what the other device chose to report.
- Notifications are stored inside the encrypted state. Desktop alerts go to the operating system,
  which may keep them. **New vaults hide file and people names in alerts** by default.

### Process hardening and temporary files

- At startup movv turns off **core dumps**, so a crash can't write keys to disk. On Linux it also
  marks the process non-dumpable, so other programs running as you can't attach a debugger.
- movv never takes passwords or phrases as command-line arguments. `MOVV_PASSWORD` and
  `MOVV_RECOVERY` exist for automated tests only (environment variables can be read by other
  programs running as you).
- No unencrypted file content is written inside the vault. **Save a copy** writes a decrypted copy
  where you choose, through a new randomly named temporary file next to it, and never overwrites
  anything else there.
- Values copied from `.env` files are cleared from the clipboard after 30 seconds, if the
  clipboard still holds them.

---

## What an attacker can learn

| Attacker | Can learn | Cannot learn |
|---|---|---|
| Network observer | That two IP addresses talk, when, and roughly how much | File contents, names, directory names, codes |
| Relay / discovery server | Device IDs, IP addresses, timing, sizes | File contents, names, who is in which directory |
| Someone on your local network | Your device ID (announced over mDNS so nearby devices can connect) | Anything else |
| Unpaired device | That movv is running at your device ID | Anything: it's refused |
| Thief with your locked laptop | How many files you have and their sizes; when the audit log grew; app preferences (no secrets) | Contents, names, keys: needs your password (≈0.5 s of Argon2id per guess) or your phrase |
| Someone with your unlocked laptop, or malware running as you | Everything in the vault | — |

---

## What is not protected

- **A compromised or unlocked computer.** While unlocked, keys are in memory. Malware running as
  you, or anyone at your unlocked computer, can read your files. Lock movv when you step away.
- **Weak passwords.** Argon2id slows guessing down, but can't save a password that's easy to guess.
- **Copies others already have.** Removing a member or a device stops future updates, and their
  copies are deleted the next time their device syncs. A modified client could keep everything it
  already received. Devices don't share a group key, so there's nothing to rotate. Each device
  encrypts its own copies with its own keys.
- **Decrypted copies you save** (Save a copy, `movv get`) are ordinary files, outside movv's protection.
- **Rolling back the whole vault.** Someone with access to your disk could put back an older copy
  of the entire vault folder. Changes to the audit log alone are detected.
- **Metadata**: file sizes and counts on disk, and timing and size of traffic on the network.
- **Memory the libraries can't wipe**: text in the app's web view (for example a password while
  you type it), the clipboard, the operating system's swap or hibernation file.
- **Desktop alerts** stay in the operating system's notification history (names hidden by default).
- **Post-quantum signatures**: device keys are Ed25519 (see above).
- **Pairing with the wrong person**: if you pair with a device ID you got from someone pretending
  to be your contact, movv can't tell.

---

## Dependencies and checks

Run these yourself; CI runs them on every push ([.github/workflows/ci.yml](.github/workflows/ci.yml)):

```sh
cargo test -p movv                                    # unit and security tests
cargo clippy -p movv --all-targets -- -D warnings     # lints
cargo audit                                           # known-vulnerable dependencies
tests/e2e.sh                                          # two devices on one machine
```

The tests include: wrong keys; changed, swapped, removed and cut-off chunks; a blob passed off as
another file or size; interrupted resumes (new key and prefix every time); a crash after the last
chunk followed by different bytes; a source file changed during resume; corrupt partial transfers;
old-format files and partial transfers; Argon2id upgrade of an old vault with its recovery phrase;
Touch ID on/off/lost (with a stand-in keychain); pairing session and failure limits; the
post-quantum key exchange; audit log tampering.

**Known advisory, reviewed:** `cargo audit` reports RUSTSEC-2026-0620 in `curve25519-dalek`
4.1.3, used only by `spake2` 0.4.0. For that version the bug is only in the AVX-512 code, which is
compiled only with a nightly Rust compiler; movv is always built with stable Rust. No `spake2`
release uses a fixed version yet. The exception and its reasoning are in
[.cargo/audit.toml](.cargo/audit.toml) and will be removed when a fix is available.

**Unaudited dependencies:** the `spake2` crate's own README says it has never had an independent
audit. The RustCrypto `chacha20poly1305` crate had a review by NCC Group, published in February 2020,
of an earlier version than the 0.10.1 used here.

---

## Reporting a vulnerability

Please **don't open a public issue** for a security problem.

Report it privately through GitHub: on this repository's **Security** tab, choose
**Report a vulnerability**. Include what you found, how to reproduce it, and which version or commit.

What to expect: an acknowledgement within 7 days, an assessment and a plan, and credit in the
release notes when the fix ships, unless you'd rather not be named. Please give us a reasonable
time to fix it before publishing details.

Good research is welcome: test only against vaults and devices you own, and don't access other
people's data.
