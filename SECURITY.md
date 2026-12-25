# movv security design

Status: early. The design uses standard, well-reviewed primitives, but this code
has not had an external security audit. Don't rely on it for high-risk data until it has.

## At rest

| What | How |
|---|---|
| Password → key | Argon2id, 64 MiB memory, 3 passes, random 16-byte salt |
| Vault data key | Random 256-bit key, wrapped with the password key (XChaCha20-Poly1305) |
| Recovery phrase | 12 BIP39 words (128 random bits + checksum). A second copy of the data key is wrapped with an Argon2id key from the phrase (same settings, own salt). The phrase itself is never stored |
| Metadata (`state.enc`) | XChaCha20-Poly1305 under the data key: device identity, trusted devices, directories, per-file keys |
| Files (`blobs/`) | Each file has its own random key. Chunked XChaCha20-Poly1305 (STREAM construction): reordering, dropping or truncating chunks is detected |
| Audit log | Each entry encrypted, BLAKE3 hash-chained to the previous one, and signed with the device's Ed25519 key |
| File permissions | Vault folder 0700, files 0600; an exclusive lock stops two processes writing at once |
| Deleting | Removing a file deletes its key from the encrypted state, so the blob can't be decrypted (crypto-shredding) |

Writes are atomic (write, fsync, rename). Secrets in memory are zeroed when dropped where the libraries allow it.

## In transit

- iroh QUIC with TLS 1.3. Each device's address is its Ed25519 public key, and the
  connection is authenticated to that key, so nobody can pretend to be a paired device.
- Relays, used when a direct connection isn't possible, only forward encrypted packets.
- Files are checked against a BLAKE3 hash and their declared size on arrival.

## Pairing (6-digit code)

1. The receiving device opens pairing with `movv serve --pairing`. It's open for 5 minutes,
   and closes after one success or 5 failed attempts.
2. The requester connects. The receiver shows a fresh random 6-digit code and the
   requester's device ID.
3. Both sides run SPAKE2 using the code, bound to both device IDs, then confirm the key in
   both directions with HMAC-SHA256. The code is never sent over the network, so someone
   watching the network learns nothing they could use to guess it offline.
4. Each code allows 3 tries. With the window limits, an online attacker gets at most 5
   guesses out of 1,000,000 per pairing window.

After pairing, both devices store each other as trusted. Connections for transfers from
any other device are refused before any data is read, and the refusal is logged.

## Signed files and the owner relay

- Every file version is signed with its author's Ed25519 device key. The signature covers the
  directory, file ID, folder, name, size, BLAKE3 hash, version and author.
- A device accepts a file version only if: the signature is valid, the author is a member with
  edit rights in its own copy of the membership list, and the device delivering it is either
  the author or the directory's owner.
- So the owner can relay files between members who haven't paired with each other, but can't
  change a file, rename it, or claim someone else wrote it. Other members can't relay at all.
- Names of members you haven't paired with come from the owner and are shown as "(via owner)".
  They are labels only; trust decisions use device keys, never names.

## Resumable transfers

- The receiver checks the signed offer before any data flows, then says where to start.
- An interrupted transfer keeps only the **encrypted** part already received, under a fresh
  random key held in the encrypted vault state. Nothing unencrypted is kept.
- On resume, the received part is decrypted in memory to rebuild the hash, and the whole file is
  still checked against the signed BLAKE3 hash at the end. A mismatch discards the partial copy.
- Unfinished transfers are deleted after 7 days.

## Background mode

- Closing the window can keep movv running in the menu bar or tray. While the vault is unlocked,
  keys stay in memory so files can arrive. The auto-lock time (Settings) still applies; locking
  stops the network service and clears the keys.
- "Start at login" starts movv locked. It never stores or skips your password.
- These preferences are stored outside the vault, in the app's settings folder, and hold no secrets.

## Recovery phrase

- Made from 16 random bytes from the operating system, shown as 12 words from the standard
  BIP39 English list, with a built-in checksum that catches typos and wrong order.
- `vault.json` holds the data key wrapped twice: once by the password, once by the phrase.
  Either can open the vault. The phrase is never written to the vault.
- Recovering checks the phrase, opens the vault, sets the new password, and records
  `vault_recovered` in the audit log. The phrase keeps working afterwards.
- A new phrase only takes effect when you confirm it, so the old one never stops working
  before you've saved the new one. Making a new phrase asks for your password again.
- **Download** writes the words to a plain text file you choose (permissions 0600 on macOS
  and Linux) and records `recovery_phrase_exported` with its location in the audit log.
  **Copy** puts them on the clipboard, where other apps can read them.
- 128 bits can't be guessed, so the phrase is safe from brute force. The risk is someone
  getting hold of it: whoever has the words or the file can open the vault.

## Deleting and leaving

- Deleting a file, folder or directory removes its per-file keys from the encrypted state and its
  encrypted blobs from disk (crypto-shredding).
- When the owner deletes a shared directory, each member gets a membership update without
  themselves in it, and their movv removes the directory and its copies. A member who leaves
  removes their copies and tells the owner, who takes them off the list. Until the owner has been
  told (up to 30 days), the member's movv ignores updates that would add it back.
- As with removing a member, a modified client could keep copies it already received.

## Receipts and notifications

- When a device opens a file someone else added (in the editor, a preview, `movv cat`) or saves a
  decrypted copy, it sends a **receipt** to the device that added the file: file id, directory,
  "opened" or "saved", time, and the reader's device id, **signed with the reader's Ed25519 key**.
- It goes straight to that device if they're paired, otherwise to the directory owner, who passes
  it on unchanged. The receiver checks the signature, that the reader is a member, and that the
  sender is the reader or the owner. A relaying owner can't forge or alter a receipt.
- Receipts travel over the same authenticated, encrypted connection as files. No server sees them.
- At most one receipt per file and kind per hour, to avoid revealing every view.
- **Receipts can be turned off** (Settings → Notifications). Then a device sends none and shows
  none from others. A modified client could stay silent; receipts say what the other device reports.
- Notifications are stored inside the encrypted vault state. Desktop alerts go to the operating
  system's notification centre; "Hide file names in alerts" keeps names and people out of them.

## Clipboard

- Values copied from the variable list (and "Copy file") are cleared from the clipboard after
  30 seconds, but only if the clipboard still holds that value, so nothing else you copied is lost.
- Clipboard managers and other apps may still see a value while it's on the clipboard.

## Sharing rules

- A shared directory has exactly one owner. Only the owner can add or remove members or
  change roles. Membership updates are accepted only from that owner.
- Editors can add files; viewers can only receive. Every device checks the sender's role
  against its own copy of the membership list before accepting a file.
- Personal directories are never sent anywhere. A directory you create stays personal
  until you share it; **My vault** can never be shared, only copies of what's in it.
- Copying a file or folder into another directory (for example from My vault into a shared
  one) decrypts it chunk by chunk in memory and encrypts it again with a new key and id.
  The copy is signed by this device. Nothing unencrypted is written to disk.
- File and directory names from other devices are checked: no slashes, control
  characters or `..`, so they can't escape the vault folder.

## Text files and the editor

- Text files (for example `.env`) are created and edited in memory and encrypted when saved,
  with a fresh random key for every version. No unencrypted copy is written to disk.
- `.env` files open with values hidden on screen until you choose to show them.
- Every save increases the version number. Devices keep the highest version. If two devices save
  the same version at the same moment, every device picks the same winner (the larger content
  hash), so all copies end up identical. The editor refuses to save over a version it hasn't seen.
- Only owners and editors can change files; a viewer's device rejects edits it has no right to make.
- Anything you copy from the editor goes to the system clipboard, where other apps can read it.

## Known limitations

- **Removed members keep what they already received.** Removing someone stops future
  updates, and their copies are deleted the next time their device syncs, but a modified
  client could keep them. This is true of any sharing system.
- **Rollback**: someone with access to your disk could restore an older copy of the whole
  vault. Tampering with or truncating the audit log alone is detected.
- **Compromised device**: malware running as your user while the vault is unlocked can
  read your files. Lock the vault (stop movv) when you're not using it.
- **`MOVV_PASSWORD`** is read for automation and tests. Other programs running as your
  user can see environment variables, so don't set it in everyday use.
- **Exported files** (`movv get`) are plain files outside the vault.
- **The recovery phrase is a second key.** Anyone with the 12 words, or a downloaded phrase
  file, can open the vault. If you skip it and forget your password, the vault can't be opened.
- Discovery uses n0's public servers (they see device IDs and IP addresses, never file
  contents). You can run your own relay and discovery servers instead.
