//! Cryptographic primitives used by movv.
//!
//! - Password → key: Argon2id (64 MiB, 3 passes).
//! - Records at rest: XChaCha20-Poly1305 with a random 24-byte nonce.
//! - Files at rest: chunked XChaCha20-Poly1305 (STREAM construction):
//!   nonce = 19-byte random prefix ‖ 32-bit chunk counter ‖ last-chunk flag,
//!   so chunks cannot be reordered, dropped, or the file truncated.

use std::io::{Read, Seek, SeekFrom, Write};

use anyhow::{Context, Result, anyhow, bail, ensure};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    KeyInit, XChaCha20Poly1305, XNonce,
    aead::{Aead, Payload},
};
use rand::{TryRng, rngs::SysRng};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

pub const KEY_LEN: usize = 32;
pub type Key = Zeroizing<[u8; KEY_LEN]>;

/// Plaintext chunk size for file encryption.
pub const CHUNK: usize = 1024 * 1024;
pub const TAG: usize = 16;
pub const PREFIX: usize = 19;
/// Size of one encrypted chunk on disk.
pub const SEALED_CHUNK: u64 = (CHUNK + TAG) as u64;

/// Fill with bytes from the operating system's secure random source (getrandom). There is no
/// safe fallback if that fails, so movv stops rather than use weak randomness.
fn os_random(b: &mut [u8]) {
    SysRng.try_fill_bytes(b).expect("the operating system's secure random source failed");
}

pub fn random_key() -> Key {
    let mut k = Zeroizing::new([0u8; KEY_LEN]);
    os_random(k.as_mut());
    k
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    os_random(&mut b);
    b
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct KdfParams {
    pub salt: String, // hex
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// Argon2id memory for new keys: 256 MiB. Measured at about 0.5 s on a 2-core machine;
/// older vaults used 64 MiB and are upgraded the next time they're unlocked.
pub const KDF_M_KIB: u32 = 256 * 1024;
pub const KDF_T: u32 = 3;
pub const KDF_P: u32 = 1;

/// Tests create many vaults, so they use less memory; the format and code path are the same.
#[cfg(not(test))]
const DEFAULT_M_KIB: u32 = KDF_M_KIB;
#[cfg(test)]
const DEFAULT_M_KIB: u32 = 32 * 1024;

impl KdfParams {
    pub fn new_default() -> Self {
        Self { salt: hex::encode(random_bytes::<16>()), m_kib: DEFAULT_M_KIB, t: KDF_T, p: KDF_P }
    }

    /// Whether these settings are weaker than what new keys get today.
    pub fn needs_upgrade(&self) -> bool {
        self.m_kib < DEFAULT_M_KIB || self.t < KDF_T
    }
}

pub fn derive_key(password: &[u8], params: &KdfParams) -> Result<Key> {
    let salt = hex::decode(&params.salt).context("bad salt")?;
    ensure!(params.m_kib >= 19 * 1024 && params.t >= 2, "KDF parameters too weak");
    let argon = Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(params.m_kib, params.t, params.p, Some(KEY_LEN)).map_err(|e| anyhow!("{e}"))?,
    );
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    argon
        .hash_password_into(password, &salt, out.as_mut())
        .map_err(|e| anyhow!("key derivation failed: {e}"))?;
    Ok(out)
}

/// Encrypt a small record. Output: nonce(24) ‖ ciphertext+tag.
pub fn seal(key: &[u8; KEY_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let nonce = random_bytes::<24>();
    let ct = cipher
        .encrypt(&XNonce::from(nonce), Payload { msg: plaintext, aad })
        .map_err(|_| anyhow!("encryption failed"))?;
    let mut out = Vec::with_capacity(24 + ct.len());
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open(key: &[u8; KEY_LEN], aad: &[u8], sealed: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(sealed.len() >= 24 + TAG, "ciphertext too short");
    let cipher = XChaCha20Poly1305::new(key.into());
    let pt = cipher
        .decrypt(&XNonce::try_from(&sealed[..24]).map_err(|_| anyhow!("bad nonce"))?, Payload { msg: &sealed[24..], aad })
        .map_err(|_| anyhow!("decryption failed: wrong password or data was tampered with"))?;
    Ok(Zeroizing::new(pt))
}

fn chunk_nonce(prefix: &[u8; PREFIX], counter: u32, last: bool) -> XNonce {
    let mut n = [0u8; 24];
    n[..PREFIX].copy_from_slice(prefix);
    n[PREFIX..PREFIX + 4].copy_from_slice(&counter.to_be_bytes());
    n[23] = last as u8;
    XNonce::from(n)
}

/// Read until `buf` is full or EOF; returns bytes read.
fn fill<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// Encrypt a stream. Format: prefix(19) ‖ chunks, each = ciphertext(≤CHUNK)+tag(16).
/// Returns the number of plaintext bytes.
pub fn encrypt_stream<R: Read, W: Write>(key: &[u8; KEY_LEN], aad: &[u8], mut r: R, mut w: W) -> Result<u64> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let prefix = random_bytes::<PREFIX>();
    w.write_all(&prefix)?;
    let mut cur = Zeroizing::new(vec![0u8; CHUNK]);
    let mut next = Zeroizing::new(vec![0u8; CHUNK]);
    let mut cur_len = fill(&mut r, &mut cur)?;
    let mut counter: u32 = 0;
    let mut total = 0u64;
    loop {
        // Look ahead to know whether this is the last chunk.
        let next_len = if cur_len == CHUNK { fill(&mut r, &mut next)? } else { 0 };
        let last = next_len == 0;
        let ct = cipher
            .encrypt(&chunk_nonce(&prefix, counter, last), Payload { msg: &cur[..cur_len], aad })
            .map_err(|_| anyhow!("encryption failed"))?;
        w.write_all(&ct)?;
        total += cur_len as u64;
        if last {
            break;
        }
        counter = counter.checked_add(1).context("file too large")?;
        std::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
    }
    w.flush()?;
    Ok(total)
}

pub fn decrypt_stream<R: Read, W: Write>(key: &[u8; KEY_LEN], aad: &[u8], mut r: R, mut w: W) -> Result<u64> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut prefix = [0u8; PREFIX];
    r.read_exact(&mut prefix).context("encrypted file is truncated")?;
    let mut cur = vec![0u8; CHUNK + TAG];
    let mut next = vec![0u8; CHUNK + TAG];
    let mut cur_len = fill(&mut r, &mut cur)?;
    let mut counter: u32 = 0;
    let mut total = 0u64;
    loop {
        ensure!(cur_len >= TAG, "encrypted file is truncated");
        let next_len = if cur_len == CHUNK + TAG { fill(&mut r, &mut next)? } else { 0 };
        let last = next_len == 0;
        let mut pt = cipher
            .decrypt(&chunk_nonce(&prefix, counter, last), Payload { msg: &cur[..cur_len], aad })
            .map_err(|_| anyhow!("file failed integrity check (tampered or truncated)"))?;
        w.write_all(&pt)?;
        total += pt.len() as u64;
        pt.zeroize();
        if last {
            break;
        }
        counter = counter.checked_add(1).context("file too large")?;
        std::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
    }
    w.flush()?;
    Ok(total)
}

/// Stored-file format 1: AAD is the file id alone (files written before format 2 still open).
pub const BLOB_V1: u8 = 1;
/// Stored-file format 2: AAD binds a format label, the file id and the declared size.
pub const BLOB_V2: u8 = 2;

/// The associated data every chunk of a stored file is sealed with.
pub fn blob_aad(fmt: u8, id: &str, size: u64) -> Result<Vec<u8>> {
    match fmt {
        BLOB_V1 => Ok(id.as_bytes().to_vec()),
        BLOB_V2 => {
            let mut a = b"movv-blob-v2\0".to_vec();
            a.extend_from_slice(&(id.len() as u16).to_be_bytes());
            a.extend_from_slice(id.as_bytes());
            a.extend_from_slice(&size.to_be_bytes());
            Ok(a)
        }
        _ => bail!("unsupported file format {fmt}; update movv"),
    }
}

/// How many chunks a file of `size` bytes is split into (an empty file still has one).
pub fn chunk_count(size: u64) -> u64 {
    if size == 0 { 1 } else { size.div_ceil(CHUNK as u64) }
}

/// Encrypts a file of known size chunk by chunk, so it can be written in pieces and
/// continued after an interruption. Produces exactly the format `encrypt_stream` writes.
pub struct ChunkWriter<W: Write> {
    cipher: XChaCha20Poly1305,
    aad: Vec<u8>,
    prefix: [u8; PREFIX],
    next: u64,
    last: u64,
    size: u64,
    buf: Zeroizing<Vec<u8>>,
    w: W,
}

impl<W: Write> ChunkWriter<W> {
    /// Start a new encrypted file; writes the random prefix.
    pub fn create(key: &[u8; KEY_LEN], aad: &[u8], size: u64, mut w: W) -> Result<Self> {
        let prefix = random_bytes::<PREFIX>();
        w.write_all(&prefix)?;
        Ok(Self::at(key, aad, prefix, size, 0, w))
    }

    /// Continue a file whose first `done` chunks are already written.
    pub fn resume(key: &[u8; KEY_LEN], aad: &[u8], prefix: [u8; PREFIX], size: u64, done: u64, w: W) -> Self {
        Self::at(key, aad, prefix, size, done, w)
    }

    fn at(key: &[u8; KEY_LEN], aad: &[u8], prefix: [u8; PREFIX], size: u64, next: u64, w: W) -> Self {
        Self {
            cipher: XChaCha20Poly1305::new(key.into()),
            aad: aad.to_vec(),
            prefix,
            next,
            last: chunk_count(size) - 1,
            size,
            buf: Zeroizing::new(Vec::with_capacity(CHUNK)),
            w,
        }
    }

    fn seal_chunk(&mut self, data: &[u8], last: bool) -> Result<()> {
        let counter = u32::try_from(self.next).context("file too large")?;
        let ct = self
            .cipher
            .encrypt(&chunk_nonce(&self.prefix, counter, last), Payload { msg: data, aad: &self.aad })
            .map_err(|_| anyhow!("encryption failed"))?;
        self.w.write_all(&ct)?;
        self.next += 1;
        Ok(())
    }

    pub fn write(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let room = CHUNK - self.buf.len();
            let take = room.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == CHUNK && self.next < self.last {
                let chunk = std::mem::replace(&mut self.buf, Zeroizing::new(Vec::with_capacity(CHUNK)));
                self.seal_chunk(&chunk, false)?;
                self.w.flush()?;
            } else if self.buf.len() == CHUNK && !data.is_empty() {
                bail!("more data than the declared size");
            }
        }
        Ok(())
    }

    /// Stop after whole non-final chunks, without sealing the last one, and hand back the
    /// writer. Used when re-encrypting the verified part of an unfinished transfer.
    pub fn pause(mut self) -> Result<W> {
        ensure!(self.buf.is_empty(), "can only pause on a chunk boundary");
        self.w.flush()?;
        Ok(self.w)
    }

    /// Seal the last chunk. Fails if fewer or more bytes arrived than declared.
    pub fn finish(mut self) -> Result<W> {
        let expect = self.size - self.last * CHUNK as u64;
        ensure!(self.next == self.last && self.buf.len() as u64 == expect, "transfer ended early or sent the wrong size");
        let chunk = std::mem::take(&mut *self.buf);
        self.seal_chunk(&chunk, true)?;
        self.w.flush()?;
        Ok(self.w)
    }
}

/// Read the prefix and decrypt the first `chunks` (non-final) chunks of a partial file,
/// feeding the plaintext to `sink`. Used to rebuild the hash before resuming.
pub fn replay_chunks<R: Read>(key: &[u8; KEY_LEN], aad: &[u8], mut r: R, chunks: u64, mut sink: impl FnMut(&[u8])) -> Result<[u8; PREFIX]> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut prefix = [0u8; PREFIX];
    r.read_exact(&mut prefix)?;
    let mut buf = vec![0u8; CHUNK + TAG];
    for i in 0..chunks {
        r.read_exact(&mut buf)?;
        let counter = u32::try_from(i).context("file too large")?;
        let pt = Zeroizing::new(
            cipher.decrypt(&chunk_nonce(&prefix, counter, false), Payload { msg: &buf, aad }).map_err(|_| anyhow!("partial transfer is corrupt"))?,
        );
        sink(&pt);
    }
    Ok(prefix)
}

/// Verify the first `chunks` chunks of a partial file under `old_key` and re-encrypt them
/// under `new_key` with a fresh random prefix. Resuming then continues under the new key, so
/// no (key, nonce) pair is ever used for two different chunks, even if the sender sends
/// different bytes the second time or the last chunk had already been sealed.
pub fn rekey_chunks<R: Read, W: Write>(
    old_key: &[u8; KEY_LEN],
    new_key: &[u8; KEY_LEN],
    aad: &[u8],
    r: R,
    chunks: u64,
    size: u64,
    w: W,
) -> Result<W> {
    ensure!(chunks < chunk_count(size), "nothing left to resume");
    let mut out = ChunkWriter::create(new_key, aad, size, w)?;
    let mut err = None;
    replay_chunks(old_key, aad, r, chunks, |b| {
        if err.is_none()
            && let Err(e) = out.write(b)
        {
            err = Some(e);
        }
    })?;
    if let Some(e) = err {
        return Err(e);
    }
    ensure!(out.next == chunks, "re-encryption stopped early");
    out.pause()
}

/// Decrypt starting at chunk `start` (so a transfer can resume from that point).
pub fn decrypt_from<R: Read + Seek, W: Write>(key: &[u8; KEY_LEN], aad: &[u8], mut r: R, start: u64, mut w: W) -> Result<u64> {
    let cipher = XChaCha20Poly1305::new(key.into());
    let mut prefix = [0u8; PREFIX];
    r.read_exact(&mut prefix).context("encrypted file is truncated")?;
    r.seek(SeekFrom::Start(PREFIX as u64 + start * SEALED_CHUNK))?;
    let mut cur = vec![0u8; CHUNK + TAG];
    let mut next = vec![0u8; CHUNK + TAG];
    let mut cur_len = fill(&mut r, &mut cur)?;
    let mut counter = u32::try_from(start).context("file too large")?;
    let mut total = 0u64;
    loop {
        ensure!(cur_len >= TAG, "encrypted file is truncated");
        let next_len = if cur_len == CHUNK + TAG { fill(&mut r, &mut next)? } else { 0 };
        let last = next_len == 0;
        let mut pt = cipher
            .decrypt(&chunk_nonce(&prefix, counter, last), Payload { msg: &cur[..cur_len], aad })
            .map_err(|_| anyhow!("file failed integrity check (tampered or truncated)"))?;
        w.write_all(&pt)?;
        total += pt.len() as u64;
        pt.zeroize();
        if last {
            break;
        }
        counter = counter.checked_add(1).context("file too large")?;
        std::mem::swap(&mut cur, &mut next);
        cur_len = next_len;
    }
    w.flush()?;
    Ok(total)
}

/// Constant-time byte comparison.
pub fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

pub fn check_password_strength(pw: &str) -> Result<()> {
    if pw.chars().count() < 12 {
        bail!("password must be at least 12 characters");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunk_writer_matches_format_and_resumes() {
        let k = random_key();
        for size in [0usize, 5, CHUNK, CHUNK + 3, 3 * CHUNK] {
            let data: Vec<u8> = (0..size).map(|i| (i * 7 % 256) as u8).collect();
            // Write in odd-sized pieces.
            let mut out = Vec::new();
            let mut w = ChunkWriter::create(&k, b"f", size as u64, &mut out).unwrap();
            for piece in data.chunks(333_333) {
                w.write(piece).unwrap();
            }
            w.finish().unwrap();
            let mut dec = Vec::new();
            decrypt_stream(&k, b"f", &out[..], &mut dec).unwrap();
            assert_eq!(dec, data, "size {size}");

            // Interrupt after the first chunk, then resume from there.
            if size > CHUNK {
                let mut part = out[..PREFIX + SEALED_CHUNK as usize].to_vec();
                let mut seen = Vec::new();
                let prefix = replay_chunks(&k, b"f", &part[..], 1, |b| seen.extend_from_slice(b)).unwrap();
                assert_eq!(seen, &data[..CHUNK]);
                let mut w = ChunkWriter::resume(&k, b"f", prefix, size as u64, 1, &mut part);
                w.write(&data[CHUNK..]).unwrap();
                w.finish().unwrap();
                let mut dec = Vec::new();
                decrypt_stream(&k, b"f", &part[..], &mut dec).unwrap();
                assert_eq!(dec, data);
                // And the sender side can start mid-file.
                let mut tail = Vec::new();
                decrypt_from(&k, b"f", std::io::Cursor::new(&out), 1, &mut tail).unwrap();
                assert_eq!(tail, &data[CHUNK..]);
            }
        }
        // Too short or too long is refused.
        let mut out = Vec::new();
        let mut w = ChunkWriter::create(&k, b"f", 10, &mut out).unwrap();
        w.write(b"12345").unwrap();
        assert!(w.finish().is_err());
    }

    #[test]
    fn release_kdf_settings() {
        assert_eq!((KDF_M_KIB, KDF_T, KDF_P), (256 * 1024, 3, 1));
        // A vault from before this change (64 MiB) is below the release default.
        const { assert!(64 * 1024 < KDF_M_KIB) };
        let old = KdfParams { salt: "00".repeat(16), m_kib: 19 * 1024, t: 2, p: 1 };
        assert!(old.needs_upgrade());
        assert!(!KdfParams::new_default().needs_upgrade());
        // Settings below the floor are refused rather than used.
        let weak = KdfParams { salt: "00".repeat(16), m_kib: 8 * 1024, t: 1, p: 1 };
        assert!(derive_key(b"pw", &weak).is_err());
    }

    #[test]
    fn rekey_keeps_plaintext_and_changes_every_chunk() {
        let k1 = random_key();
        let k2 = random_key();
        let data: Vec<u8> = (0..(3 * CHUNK + 9)).map(|i| (i % 211) as u8).collect();
        let mut old = Vec::new();
        let mut w = ChunkWriter::create(&k1, b"id", data.len() as u64, &mut old).unwrap();
        w.write(&data[..2 * CHUNK + 5]).unwrap();
        drop(w);
        let mut fresh = rekey_chunks(&k1, &k2, b"id", &old[..], 2, data.len() as u64, Vec::new()).unwrap();
        assert_eq!(fresh.len(), PREFIX + 2 * SEALED_CHUNK as usize);
        assert_ne!(fresh[..PREFIX], old[..PREFIX]);
        for i in 0..2 {
            let s = PREFIX + i * SEALED_CHUNK as usize;
            assert_ne!(fresh[s..s + 32], old[s..s + 32]);
        }
        let prefix: [u8; PREFIX] = fresh[..PREFIX].try_into().unwrap();
        let mut w = ChunkWriter::resume(&k2, b"id", prefix, data.len() as u64, 2, &mut fresh);
        w.write(&data[2 * CHUNK..]).unwrap();
        w.finish().unwrap();
        let mut out = Vec::new();
        decrypt_stream(&k2, b"id", &fresh[..], &mut out).unwrap();
        assert_eq!(out, data);
        // The wrong old key, or nothing left to resume, is refused.
        assert!(rekey_chunks(&k2, &k1, b"id", &old[..], 2, data.len() as u64, Vec::new()).is_err());
        assert!(rekey_chunks(&k1, &k2, b"id", &old[..], 4, data.len() as u64, Vec::new()).is_err());
    }

    #[test]
    fn record_roundtrip_and_tamper() {
        let k = random_key();
        let mut s = seal(&k, b"aad", b"hello").unwrap();
        assert_eq!(&**open(&k, b"aad", &s).unwrap(), b"hello");
        assert!(open(&k, b"other", &s).is_err());
        let n = s.len() - 1;
        s[n] ^= 1;
        assert!(open(&k, b"aad", &s).is_err());
    }

    #[test]
    fn stream_roundtrip_sizes() {
        let k = random_key();
        for size in [0usize, 1, CHUNK - 1, CHUNK, CHUNK + 1, 3 * CHUNK + 7] {
            let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
            let mut enc = Vec::new();
            encrypt_stream(&k, b"f", &data[..], &mut enc).unwrap();
            let mut dec = Vec::new();
            decrypt_stream(&k, b"f", &enc[..], &mut dec).unwrap();
            assert_eq!(dec, data, "size {size}");
        }
    }

    #[test]
    fn stream_detects_truncation_and_tamper() {
        let k = random_key();
        let data = vec![7u8; 2 * CHUNK + 10];
        let mut enc = Vec::new();
        encrypt_stream(&k, b"f", &data[..], &mut enc).unwrap();
        // Drop the final chunk exactly at a chunk boundary.
        let cut = PREFIX + 2 * (CHUNK + TAG);
        assert!(decrypt_stream(&k, b"f", &enc[..cut], &mut Vec::new()).is_err());
        let mut bad = enc.clone();
        bad[PREFIX + 5] ^= 1;
        assert!(decrypt_stream(&k, b"f", &bad[..], &mut Vec::new()).is_err());
        assert!(decrypt_stream(&k, b"g", &enc[..], &mut Vec::new()).is_err());
    }
}
