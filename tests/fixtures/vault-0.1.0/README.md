# Test vault made by movv 0.1.0

Made with the movv CLI at commit afc85c0 (before the RustCrypto 0.11 upgrade), with
chacha20poly1305 0.10.1, argon2 0.5.3 (Argon2id, 256 MiB, t=3), sha2 0.10, hmac 0.12, bip39 2.2.
`tests/compat.rs` checks that every later version still opens it byte for byte.

**Test-only secrets, used nowhere else:**
- password: `fixture password for tests`
- recovery phrase: `produce dad index just since damp grit cloth gate trash lunar bless`

Contents of "My vault": `notes.txt` (`hello from movv 0.1.0\n`) and `two-chunks.bin`
(1 MiB + 100 bytes; byte i = (i*7+3) % 251), which spans two encrypted chunks.

Never edit these files: make a new fixture folder for a new format instead.
