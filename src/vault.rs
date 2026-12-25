//! The encrypted vault: everything movv stores on disk.
//!
//! Layout (default `~/.movv`, override with `MOVV_HOME`), permissions 0700/0600:
//!   vault.json   plaintext header: KDF params + the data key wrapped by the password key
//!   state.enc    all metadata (identity key, trusted devices, directories, file keys), encrypted
//!   audit.log    one encrypted, signed, hash-chained entry per line
//!   blobs/<id>   file contents, each encrypted with its own random key
//!   .lock        held exclusively while the vault is open

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, anyhow, bail, ensure};
use iroh::{PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::{self, KEY_LEN, Key, KdfParams};

const HEADER_AAD: &[u8] = b"movv-header-v1";
const STATE_AAD: &[u8] = b"movv-state-v1";
const AUDIT_AAD: &[u8] = b"movv-audit-v1";
const RECOVERY_AAD: &[u8] = b"movv-recovery-v1";
const TOUCHID_AAD: &[u8] = b"movv-touchid-v1";
/// Words in a recovery phrase (128 bits of randomness, BIP39 English word list).
pub const RECOVERY_WORDS: usize = 12;
pub const PERSONAL_DIR_NAME: &str = "My vault";
/// Largest text file the in-app editor will open or save.
pub const MAX_TEXT_BYTES: usize = 5 * 1024 * 1024;

fn one() -> u64 {
    1
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

pub fn default_home() -> PathBuf {
    if let Some(h) = std::env::var_os("MOVV_HOME") {
        return PathBuf::from(h);
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| ".".into());
    home.join(".movv")
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Viewer,
    Editor,
    Owner,
}

impl Role {
    pub fn can_write(self) -> bool {
        self >= Role::Editor
    }
}

impl std::str::FromStr for Role {
    type Err = anyhow::Error;
    fn from_str(s: &str) -> Result<Self> {
        match s {
            "viewer" | "view" => Ok(Role::Viewer),
            "editor" | "edit" => Ok(Role::Editor),
            _ => bail!("role must be 'viewer' or 'editor'"),
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum DirKind {
    Personal,
    Shared,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Device {
    pub name: String,
    pub trusted_since: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Dir {
    pub name: String,
    pub kind: DirKind,
    pub owner: String,
    pub members: BTreeMap<String, Role>,
    pub created: u64,
    /// Empty folders created on this device. Folders that hold files come from the files themselves.
    #[serde(default)]
    pub folders: BTreeSet<String>,
    /// Display names of members, as the owner knows them. Only used for showing names.
    #[serde(default)]
    pub member_names: BTreeMap<String, String>,
    /// Devices that could edit and have since been removed or made viewers. Their earlier files
    /// may still be passed on by the owner (they were accepted while they could edit).
    #[serde(default)]
    pub former: BTreeSet<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FileMeta {
    pub dir: String,
    pub name: String,
    pub size: u64,
    pub blake3: String,
    pub key: KeyHex, // per-file key, never leaves the encrypted state
    /// How the stored blob is sealed (see `crypto::blob_aad`). Files from before format 2 have none.
    #[serde(default = "fmt_v1")]
    pub fmt: u8,
    pub added_by: String,
    pub added_at: u64,
    /// `Some(t)` = temporary copy, deleted after `t`. `None` = kept.
    pub expires_at: Option<u64>,
    /// Starts at 1 and goes up by one with every edit. Devices keep the highest version.
    #[serde(default = "one")]
    pub version: u64,
    #[serde(default)]
    pub edited_by: Option<String>,
    #[serde(default)]
    pub edited_at: Option<u64>,
    /// Folder inside the directory, like "Photos/2026". Empty = top level.
    #[serde(default)]
    pub folder: String,
    /// Device that wrote the current version, and its Ed25519 signature over the version.
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub sig: String,
    /// Devices that have this version (filled in as deliveries succeed).
    #[serde(default)]
    pub delivered_to: BTreeSet<String>,
    #[serde(default)]
    pub delivered_noticed: bool,
    #[serde(default)]
    pub expiry_warned: bool,
}

/// A file version as sent between devices. The author's signature covers every field,
/// so a relaying owner can't change it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Incoming {
    pub file: String,
    pub dir: String,
    #[serde(default)]
    pub folder: String,
    pub name: String,
    pub size: u64,
    pub blake3: String,
    pub version: u64,
    pub author: String,
    pub sig: String,
}

/// What the receiver tells the sender before the data flows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Begin {
    /// Already have this version (or newer).
    Skip,
    /// Send the plaintext starting at this byte offset (non-zero when resuming).
    From(u64),
}

/// A secret key written as hex, as it's kept inside the encrypted state. It's wiped from memory
/// when dropped (every clone too) and never printed by `{:?}`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Default)]
#[serde(transparent)]
pub struct KeyHex(String);

impl KeyHex {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Decode into a fixed-size key that is also wiped when dropped.
    pub fn bytes<const N: usize>(&self) -> Result<Zeroizing<[u8; N]>> {
        let v = Zeroizing::new(hex::decode(&self.0).map_err(|_| anyhow!("corrupt key"))?);
        let mut out = Zeroizing::new([0u8; N]);
        ensure!(v.len() == N, "corrupt key");
        out.copy_from_slice(&v);
        Ok(out)
    }
}

impl From<String> for KeyHex {
    fn from(s: String) -> Self {
        KeyHex(s)
    }
}

impl Drop for KeyHex {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl std::fmt::Debug for KeyHex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyHex(<redacted>)")
    }
}

fn fmt_v1() -> u8 {
    crypto::BLOB_V1
}

/// A stored file ready to be read: its key (wiped when dropped) and where it is.
pub struct BlobReader {
    key: Key,
    aad: Vec<u8>,
    size: u64,
    path: PathBuf,
}

impl BlobReader {
    /// Decrypt from byte `offset` (a multiple of the chunk size) to the end.
    pub fn read_from<W: Write>(&self, offset: u64, w: W) -> Result<u64> {
        ensure!(offset.is_multiple_of(crypto::CHUNK as u64) && offset <= self.size, "invalid resume point");
        let src = BufReader::new(File::open(&self.path)?);
        crypto::decrypt_from(&self.key, &self.aad, src, offset / crypto::CHUNK as u64, w)
    }
}

/// A file being added (see `Vault::prepare_add`). `run` does the slow encryption and needs no vault.
pub struct AddJob {
    id: String,
    key: Key,
    tmp: PathBuf,
    dir: String,
    folder: String,
    name: String,
    src: PathBuf,
    limit: u64,
}

/// An added file, encrypted and ready for `Vault::commit_add`.
pub struct AddReady {
    job: AddJob,
    size: u64,
    hash: String,
}

impl AddJob {
    pub fn run(self) -> Result<AddReady> {
        let res = (|| -> Result<(u64, String)> {
            let mut src = File::open(&self.src).with_context(|| format!("can't open {}", self.src.display()))?;
            let size = src.metadata()?.len();
            ensure!(size <= self.limit, "file is larger than the allowed limit");
            let aad = crypto::blob_aad(crypto::BLOB_V2, &self.id, size)?;
            let mut cw = crypto::ChunkWriter::create(&self.key, &aad, size, BufWriter::new(private_file(&self.tmp)?))?;
            let mut hasher = blake3::Hasher::new();
            let mut buf = Zeroizing::new(vec![0u8; 256 * 1024]);
            loop {
                let n = src.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                // Fails if the file grows while it's being read.
                cw.write(&buf[..n]).context("the file changed while it was being added")?;
            }
            // Fails if it shrank.
            cw.finish().context("the file changed while it was being added")?.into_inner().map_err(|e| anyhow!("{e}"))?.sync_all()?;
            Ok((size, hasher.finalize().to_hex().to_string()))
        })();
        match res {
            Ok((size, hash)) => Ok(AddReady { job: self, size, hash }),
            Err(e) => {
                let _ = fs::remove_file(&self.tmp);
                Err(e)
            }
        }
    }
}

/// One file of a copy (see `Vault::plan_copy_file`).
pub struct CopyJob {
    src: String,
    src_version: u64,
    src_hash: String,
    blob: BlobReader,
    name: String,
    size: u64,
    dest: String,
    new: String,
    key: Key,
    tmp: PathBuf,
}

/// A planned copy or move. `run` re-encrypts the files without the vault; then
/// `Vault::commit_copy` puts them in place.
pub struct CopyPlan {
    from_dir: String,
    to_dir: String,
    jobs: Vec<CopyJob>,
    folders: Vec<String>,
    remove_folder: Option<String>,
    remove_original: bool,
    label: String,
    single: bool,
}

/// A copy whose files are re-encrypted and waiting for `Vault::commit_copy`.
pub struct CopyReady {
    plan: CopyPlan,
    hashes: Vec<String>,
}

impl CopyPlan {
    /// The slow part: decrypt each file and encrypt it again under its new key, checking it
    /// against its recorded fingerprint. Leaves no temporary files if anything fails.
    pub fn run(self) -> Result<CopyReady> {
        let mut hashes = Vec::with_capacity(self.jobs.len());
        for j in &self.jobs {
            let res = (|| -> Result<String> {
                let aad = crypto::blob_aad(crypto::BLOB_V2, &j.new, j.size)?;
                let mut cw = crypto::ChunkWriter::create(&j.key, &aad, j.size, BufWriter::new(private_file(&j.tmp)?))?;
                let mut sink = Reencrypt { out: &mut cw, hasher: blake3::Hasher::new() };
                let n = j.blob.read_from(0, &mut sink)?;
                ensure!(n == j.size, "stored file has the wrong size");
                let hash = sink.hasher.finalize().to_hex().to_string();
                ensure!(hash == j.src_hash, "stored file failed its integrity check");
                cw.finish()?.into_inner().map_err(|e| anyhow!("{e}"))?.sync_all()?;
                Ok(hash)
            })();
            match res {
                Ok(h) => hashes.push(h),
                Err(e) => {
                    for j in &self.jobs {
                        let _ = fs::remove_file(&j.tmp);
                    }
                    return Err(e);
                }
            }
        }
        Ok(CopyReady { plan: self, hashes })
    }
}

/// What `receive_check` decided about an offered file version.
#[derive(Debug, PartialEq, Eq)]
pub enum Check {
    Skip,
    Fresh,
    /// Resume after this many chunks (after re-encrypting them under a new key).
    Resume(u64),
}

/// A pending re-encryption of an unfinished transfer (see `Vault::rekey_plan`).
pub struct RekeyPlan {
    old: Key,
    new: Key,
    aad: Vec<u8>,
    recv: PathBuf,
    tmp: PathBuf,
    done: u64,
    size: u64,
    version: u64,
}

impl RekeyPlan {
    /// The slow part: check and re-encrypt the received chunks into a new temporary file.
    pub fn run(&self) -> Result<()> {
        let res = (|| -> Result<()> {
            let r = BufReader::new(File::open(&self.recv)?);
            let w = crypto::rekey_chunks(&self.old, &self.new, &self.aad, r, self.done, self.size, BufWriter::new(private_file(&self.tmp)?))?;
            w.into_inner().map_err(|e| anyhow!("{e}"))?.sync_all()?;
            Ok(())
        })();
        if res.is_err() {
            let _ = fs::remove_file(&self.tmp);
        }
        res
    }
}

/// An unfinished incoming transfer, kept so it can resume.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Partial {
    key: KeyHex,
    #[serde(default = "fmt_v1")]
    fmt: u8,
    version: u64,
    blake3: String,
    size: u64,
    started: u64,
}

/// An incoming transfer in progress. `run` does the slow part (network + encryption)
/// without needing the vault, so other work can go on meanwhile.
pub struct Receiving {
    inc: Incoming,
    offset: u64,
    key: Key,
    fmt: u8,
    path: PathBuf,
    hash: Option<String>,
}

impl Receiving {
    pub fn file(&self) -> &str {
        &self.inc.file
    }

    pub fn run<R: Read>(&mut self, mut reader: R) -> Result<()> {
        let inc = &self.inc;
        let aad = &crypto::blob_aad(self.fmt, &inc.file, inc.size)?;
        let done = self.offset / crypto::CHUNK as u64;
        let mut hasher = blake3::Hasher::new();
        let res = (|| -> Result<()> {
            let mut w = if done == 0 {
                crypto::ChunkWriter::create(&self.key, aad, inc.size, BufWriter::new(private_file(&self.path)?))?
            } else {
                let prefix = crypto::replay_chunks(&self.key, aad, BufReader::new(File::open(&self.path)?), done, |b| {
                    hasher.update(b);
                })?;
                let mut f = OpenOptions::new().write(true).open(&self.path)?;
                f.set_len(crypto::PREFIX as u64 + done * crypto::SEALED_CHUNK)?;
                f.seek(SeekFrom::End(0))?;
                crypto::ChunkWriter::resume(&self.key, aad, prefix, inc.size, done, BufWriter::new(f))
            };
            let mut buf = Zeroizing::new(vec![0u8; 256 * 1024]);
            let mut got = self.offset;
            loop {
                let n = reader.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                got += n as u64;
                ensure!(got <= inc.size, "more data than declared");
                hasher.update(&buf[..n]);
                w.write(&buf[..n])?;
            }
            let f = w.finish()?.into_inner().map_err(|e| anyhow!("{e}"))?;
            f.sync_all()?;
            Ok(())
        })();
        res.context("transfer interrupted; it will continue from here next time")?;
        self.hash = Some(hasher.finalize().to_hex().to_string());
        Ok(())
    }
}

/// The message a file version's author signs.
#[allow(clippy::too_many_arguments)]
pub fn file_digest(dir: &str, file: &str, folder: &str, name: &str, size: u64, blake3_hex: &str, version: u64, author: &str) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("movv file version signature v1");
    for part in [dir, file, folder, name, blake3_hex, author] {
        h.update(&(part.len() as u64).to_le_bytes());
        h.update(part.as_bytes());
    }
    h.update(&size.to_le_bytes());
    h.update(&version.to_le_bytes());
    *h.finalize().as_bytes()
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Outgoing {
    Invite { peer: String, dir: String },
    File { peer: String, file: String },
    /// "I opened / saved a copy of your file", for the file's author.
    Receipt { peer: String, receipt: Receipt },
    /// From the owner: this directory was deleted, so remove your copy.
    DirGone { peer: String, dir: String, name: String },
    /// From a member to the owner: I left this directory.
    Leave { peer: String, dir: String },
    /// Files (and maybe a folder) deleted from a shared directory, for everyone.
    Removal { peer: String, removal: Removal },
}

impl Outgoing {
    pub fn peer(&self) -> &str {
        match self {
            Outgoing::Invite { peer, .. }
            | Outgoing::File { peer, .. }
            | Outgoing::Receipt { peer, .. }
            | Outgoing::DirGone { peer, .. }
            | Outgoing::Leave { peer, .. }
            | Outgoing::Removal { peer, .. } => peer,
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ReceiptKind {
    Opened,
    Saved,
}

/// Signed by the device that opened the file, so the owner can pass it on without being able to fake one.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub file: String,
    pub dir: String,
    pub kind: ReceiptKind,
    pub by: String,
    pub at: u64,
    pub sig: String,
}

/// "These file versions (and this folder) were deleted from a shared directory", signed by the
/// owner or editor who deleted them, so the owner can pass it on without being able to fake one.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Removal {
    pub dir: String,
    /// (file id, version deleted). Only that version or older is removed; a newer edit wins.
    pub files: Vec<(String, u64)>,
    /// A folder deleted with everything in it, or "" when only files were deleted.
    pub folder: String,
    pub by: String,
    pub at: u64,
    pub sig: String,
}

pub fn removal_digest(dir: &str, files: &[(String, u64)], folder: &str, by: &str, at: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("movv removal signature v1");
    for part in [dir, folder, by] {
        h.update(&(part.len() as u32).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.update(&(files.len() as u32).to_be_bytes());
    for (id, v) in files {
        h.update(&(id.len() as u32).to_be_bytes());
        h.update(id.as_bytes());
        h.update(&v.to_be_bytes());
    }
    h.update(&at.to_be_bytes());
    *h.finalize().as_bytes()
}

/// A deleted file version, remembered for a while so an older copy can't bring it back.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Tombstone {
    pub dir: String,
    pub version: u64,
    pub at: u64,
}

const TOMBSTONE_DAYS: u64 = 90;

pub fn receipt_digest(file: &str, dir: &str, kind: ReceiptKind, by: &str, at: u64) -> [u8; 32] {
    let mut h = blake3::Hasher::new_derive_key("movv receipt signature v1");
    for part in [file, dir, if kind == ReceiptKind::Opened { "opened" } else { "saved" }, by] {
        h.update(&(part.len() as u32).to_be_bytes());
        h.update(part.as_bytes());
    }
    h.update(&at.to_be_bytes());
    *h.finalize().as_bytes()
}

/// What this device wants to be told about.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(default)]
pub struct NoticePrefs {
    pub delivered: bool,
    pub opened: bool,
    pub saved: bool,
    pub changed: bool,
    pub expiring: bool,
    pub desktop: bool,
    pub hide_names: bool,
    /// Send receipts when this device opens or saves someone else's file. Off = no receipts either way.
    pub send_receipts: bool,
}

impl Default for NoticePrefs {
    fn default() -> Self {
        NoticePrefs { delivered: true, opened: true, saved: true, changed: true, expiring: true, desktop: true, hide_names: true, send_receipts: true }
    }
}

/// One entry in the notification list.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Notice {
    pub id: u64,
    pub at: u64,
    /// opened, saved, delivered, changed, added, expiring, pairing, refused
    pub kind: String,
    pub title: String,
    pub detail: String,
    #[serde(default)]
    pub file: Option<String>,
    #[serde(default)]
    pub dir: Option<String>,
    #[serde(default)]
    pub read: bool,
}

/// Called for each new notice (the desktop app shows an alert). Gets the device's preferences.
pub type NoticeHook = Box<dyn Fn(&Notice, &NoticePrefs) + Send>;
const MAX_NOTICES: usize = 300;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Settings {
    pub temp_days: u64,
    pub max_file_bytes: u64,
    #[serde(default)]
    pub notices: NoticePrefs,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct AuditHead {
    pub seq: u64,
    pub hash: String,
}

#[derive(Serialize, Deserialize)]
pub struct State {
    identity: KeyHex, // device secret key
    pub device_name: String,
    pub devices: BTreeMap<String, Device>,
    pub dirs: BTreeMap<String, Dir>,
    pub files: BTreeMap<String, FileMeta>,
    pub outbox: Vec<Outgoing>,
    pub audit_head: AuditHead,
    pub settings: Settings,
    #[serde(default)]
    pub partials: BTreeMap<String, Partial>,
    /// The personal directory created with the vault ("My vault"). It never leaves this computer.
    #[serde(default)]
    pub main_dir: String,
    #[serde(default)]
    pub notices: Vec<Notice>,
    #[serde(default)]
    pub notice_seq: u64,
    /// When this device last sent a receipt for a file ("file:kind" → time), to avoid repeats.
    #[serde(default)]
    pub receipts_sent: BTreeMap<String, u64>,
    /// Shared directories this device left, until the owner has been told (no quiet re-joining).
    #[serde(default)]
    pub left_dirs: BTreeMap<String, u64>,
    /// Recently deleted shared files (file id → what was deleted), see `Tombstone`.
    #[serde(default)]
    pub deleted: BTreeMap<String, Tombstone>,
}

#[derive(Serialize, Deserialize, Clone)]
struct Header {
    version: u32,
    kdf: KdfParams,
    wrapped_key: String, // hex
    /// The same data key, wrapped a second time by a key derived from the recovery phrase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    recovery: Option<RecoveryWrap>,
    /// The data key wrapped a third time, by a random key kept in the macOS keychain behind
    /// Touch ID. Present only while Touch ID unlock is turned on for this vault on this Mac.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    touchid: Option<TouchIdWrap>,
}

#[derive(Serialize, Deserialize, Clone)]
struct TouchIdWrap {
    /// Keychain account name of the item (random, so several vaults never collide).
    account: String,
    wrapped_key: String, // hex
    created: u64,
}

#[derive(Serialize, Deserialize, Clone)]
struct RecoveryWrap {
    kdf: KdfParams,
    wrapped_key: String, // hex
    created: u64,
}

fn read_header(home: &Path) -> Result<Header> {
    let header: Header = serde_json::from_slice(&fs::read(home.join("vault.json"))?).context("corrupt vault header")?;
    ensure!(header.version == 1, "unsupported vault version");
    Ok(header)
}

fn write_header(home: &Path, header: &Header) -> Result<()> {
    atomic_write(&home.join("vault.json"), serde_json::to_string_pretty(header)?.as_bytes())
}

/// Check a typed recovery phrase and put it in one standard form (lower case, single spaces).
pub fn normalize_phrase(phrase: &str) -> Result<Zeroizing<String>> {
    let words: Vec<Zeroizing<String>> = phrase
        .split(|c: char| c.is_whitespace() || c == ',')
        .filter(|w| !w.is_empty())
        .map(|w| Zeroizing::new(w.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.').to_lowercase()))
        .filter(|w| !w.is_empty())
        .collect();
    ensure!(words.len() == RECOVERY_WORDS, "the recovery phrase has {RECOVERY_WORDS} words; {} were entered", words.len());
    for (i, w) in words.iter().enumerate() {
        ensure!(bip39::Language::English.find_word(w).is_some(), "word {} isn't in the recovery word list — check its spelling", i + 1);
    }
    let joined = Zeroizing::new(words.iter().map(|w| w.as_str()).collect::<Vec<_>>().join(" "));
    bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &joined)
        .map_err(|_| anyhow!("these words don't belong together — check their order and spelling"))?;
    Ok(joined)
}

/// A new random 12-word phrase. It does nothing until passed to [`Vault::set_recovery_phrase`].
pub fn generate_recovery_phrase() -> Result<Zeroizing<String>> {
    new_phrase()
}

fn new_phrase() -> Result<Zeroizing<String>> {
    let entropy = Zeroizing::new(crypto::random_bytes::<16>());
    let m = bip39::Mnemonic::from_entropy_in(bip39::Language::English, entropy.as_ref()).map_err(|e| anyhow!("{e}"))?;
    Ok(Zeroizing::new(m.words().collect::<Vec<_>>().join(" ")))
}

/// Writes plaintext it receives into a [`crypto::ChunkWriter`], hashing it on the way.
struct Reencrypt<'a, W: Write> {
    out: &'a mut crypto::ChunkWriter<W>,
    hasher: blake3::Hasher,
}

impl<W: Write> Write for Reencrypt<'_, W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.out.write(buf).map_err(std::io::Error::other)?;
        self.hasher.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AuditEntry {
    pub seq: u64,
    pub time: u64,
    pub event: String,
    pub details: String,
    pub prev: String,
}

#[derive(Serialize, Deserialize)]
struct SignedEntry {
    entry: AuditEntry,
    hash: String,
    sig: String,
}

pub struct Vault {
    home: PathBuf,
    key: Key,
    pub state: State,
    _lock: File,
    /// Told about every new notice (not saved).
    pub on_notice: Option<NoticeHook>,
}

impl std::fmt::Debug for Vault {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Vault").field("home", &self.home).finish_non_exhaustive()
    }
}

fn private_dir(p: &Path) -> Result<()> {
    fs::create_dir_all(p)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(p, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

fn private_file(p: &Path) -> Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    Ok(o.open(p)?)
}

/// The files and empty folders of a folder on this computer, as they'll be laid out in the vault
/// under `folder`. Symbolic links are skipped. Reads only the local disk; no vault needed.
pub struct TreePlan {
    pub files: Vec<(String, PathBuf)>,
    pub empty: Vec<String>,
}

pub fn plan_tree(folder: &str, root: &Path) -> Result<TreePlan> {
    let base = valid_name(&root.file_name().ok_or_else(|| anyhow!("not a folder"))?.to_string_lossy())?;
    let top = join_folder(&valid_folder(folder)?, &base);
    let mut stack = vec![(root.to_path_buf(), top)];
    let mut plan = TreePlan { files: Vec::new(), empty: Vec::new() };
    while let Some((path, into)) = stack.pop() {
        let mut entries: Vec<_> = fs::read_dir(&path)?.flatten().collect();
        entries.sort_by_key(|e| e.file_name());
        if entries.is_empty() {
            plan.empty.push(into.clone());
        }
        for e in entries {
            let meta = fs::symlink_metadata(e.path())?;
            let Ok(name) = valid_name(&e.file_name().to_string_lossy()) else { continue };
            if meta.file_type().is_symlink() {
                continue;
            } else if meta.is_dir() {
                stack.push((e.path(), join_folder(&into, &name)));
            } else if meta.is_file() {
                ensure!(plan.files.len() < 10_000, "that folder has more than 10,000 files");
                plan.files.push((into.clone(), e.path()));
            }
        }
    }
    Ok(plan)
}

/// Decrypt a stored file to `out` through a new temporary file next to it. No vault needed.
pub fn export_to(blob: &BlobReader, out: &Path) -> Result<()> {
    let parent = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let base = out.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let tmp = parent.join(format!(".{base}.{}.movv-tmp", hex::encode(crypto::random_bytes::<6>())));
    write_export(blob, &tmp, out)
}

fn write_export(blob: &BlobReader, tmp: &Path, out: &Path) -> Result<()> {
    let res = new_private_file(tmp).and_then(|f| {
        let mut w = BufWriter::new(f);
        let n = blob.read_from(0, &mut w)?;
        ensure!(n == blob.size, "stored file has the wrong size");
        w.into_inner().map_err(|e| anyhow!("{e}"))?.sync_all()?;
        Ok(())
    });
    if let Err(e) = res {
        let _ = fs::remove_file(tmp);
        return Err(e);
    }
    fs::rename(tmp, out)?;
    Ok(())
}

/// Create a file that must not exist yet, readable only by this user.
fn new_private_file(p: &Path) -> Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    Ok(o.open(p)?)
}

/// Write via temp file + fsync + rename so a crash never leaves a half-written file.
fn atomic_write(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = private_file(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

fn take_lock(home: &Path) -> Result<File> {
    let f = OpenOptions::new().create(true).write(true).truncate(false).open(home.join(".lock"))?;
    f.try_lock().map_err(|_| anyhow!("the vault is already open in another movv process"))?;
    Ok(f)
}

pub fn valid_name(name: &str) -> Result<String> {
    let n = name.trim();
    ensure!(!n.is_empty() && n.len() <= 255, "name must be 1–255 bytes");
    ensure!(n != "." && n != "..", "invalid name");
    ensure!(
        !n.chars().any(|c| c == '/' || c == '\\' || c.is_control()),
        "name may not contain slashes or control characters"
    );
    Ok(n.to_string())
}

/// Check and normalise a folder path like "Photos/2026". Empty means the top level.
pub fn valid_folder(folder: &str) -> Result<String> {
    let t = folder.trim().trim_matches('/');
    if t.is_empty() {
        return Ok(String::new());
    }
    let parts = t.split('/').map(valid_name).collect::<Result<Vec<_>>>()?;
    ensure!(parts.len() <= 16 && t.len() <= 1024, "folder path is too deep");
    Ok(parts.join("/"))
}

/// "Photos/2026/a.jpg" → ("Photos/2026", "a.jpg").
pub fn split_path(path: &str) -> (String, String) {
    let p = path.trim().trim_matches('/');
    match p.rfind('/') {
        Some(i) => (p[..i].to_string(), p[i + 1..].to_string()),
        None => (String::new(), p.to_string()),
    }
}

pub fn join_folder(a: &str, b: &str) -> String {
    match (a.is_empty(), b.is_empty()) {
        (true, _) => b.to_string(),
        (_, true) => a.to_string(),
        _ => format!("{a}/{b}"),
    }
}

pub fn short(id: &str) -> String {
    if id.len() > 16 { format!("{}…{}", &id[..8], &id[id.len() - 8..]) } else { id.to_string() }
}

impl Vault {
    pub fn exists(home: &Path) -> bool {
        home.join("vault.json").exists()
    }

    pub fn init(home: &Path, password: &str, device_name: &str) -> Result<Vault> {
        ensure!(!Self::exists(home), "a vault already exists at {}", home.display());
        crypto::check_password_strength(password)?;
        private_dir(home)?;
        private_dir(&home.join("blobs"))?;
        let lock = take_lock(home)?;

        let kdf = KdfParams::new_default();
        let pw_key = crypto::derive_key(password.as_bytes(), &kdf)?;
        let data_key = crypto::random_key();
        let wrapped = crypto::seal(&pw_key, HEADER_AAD, data_key.as_ref())?;
        let header = Header { version: 1, kdf, wrapped_key: hex::encode(wrapped), recovery: None, touchid: None };

        let secret = SecretKey::generate();
        let me = secret.public().to_string();
        let mut members = BTreeMap::new();
        members.insert(me.clone(), Role::Owner);
        let mut dirs = BTreeMap::new();
        let main_dir = hex::encode(crypto::random_bytes::<16>());
        dirs.insert(
            main_dir.clone(),
            Dir { name: PERSONAL_DIR_NAME.into(), kind: DirKind::Personal, owner: me, members, created: now(), folders: BTreeSet::new(), member_names: BTreeMap::new(), former: BTreeSet::new() },
        );
        let state = State {
            identity: hex::encode(secret.to_bytes()).into(),
            device_name: valid_name(device_name)?,
            devices: BTreeMap::new(),
            dirs,
            files: BTreeMap::new(),
            outbox: Vec::new(),
            audit_head: AuditHead::default(),
            settings: Settings { temp_days: 7, max_file_bytes: 20 * 1024 * 1024 * 1024, notices: NoticePrefs::default() },
            partials: BTreeMap::new(),
            main_dir,
            notices: Vec::new(),
            notice_seq: 0,
            receipts_sent: BTreeMap::new(),
            left_dirs: BTreeMap::new(),
            deleted: BTreeMap::new(),
        };
        let mut v = Vault { home: home.to_path_buf(), key: data_key, state, _lock: lock, on_notice: None };
        write_header(home, &header)?;
        v.audit("vault_created", format!("device name '{}'", v.state.device_name))?;
        Ok(v)
    }

    pub fn unlock(home: &Path, password: &str) -> Result<Vault> {
        ensure!(Self::exists(home), "no vault at {} — run `movv init` first", home.display());
        let lock = take_lock(home)?;
        let header = read_header(home)?;
        let pw_key = crypto::derive_key(password.as_bytes(), &header.kdf)?;
        let wrapped = hex::decode(&header.wrapped_key)?;
        let dk = crypto::open(&pw_key, HEADER_AAD, &wrapped).map_err(|_| anyhow!("wrong password"))?;
        let mut v = Self::open_with_key(home, &dk, lock)?;
        if header.kdf.needs_upgrade() {
            // Not fatal: the vault opened, and the old settings keep working until this succeeds.
            if let Err(e) = v.upgrade_password_kdf(password, &header) {
                v.audit("kdf_upgrade_failed", format!("{e:#}"))?;
            }
        }
        Ok(v)
    }

    /// Re-wrap the data key under the current, stronger Argon2id settings. vault.json is copied
    /// to vault.json.bak first and the new header is checked to open before the copy is removed
    /// (the copy holds the old, weaker wrap, so it isn't kept once it's no longer needed).
    fn upgrade_password_kdf(&mut self, password: &str, old: &Header) -> Result<()> {
        let path = self.home.join("vault.json");
        let backup = self.home.join("vault.json.bak");
        fs::copy(&path, &backup).context("backing up vault.json")?;
        let res = (|| -> Result<()> {
            let kdf = KdfParams::new_default();
            let pw_key = crypto::derive_key(password.as_bytes(), &kdf)?;
            let mut header = old.clone();
            header.wrapped_key = hex::encode(crypto::seal(&pw_key, HEADER_AAD, self.key.as_ref())?);
            header.kdf = kdf;
            write_header(&self.home, &header)?;
            let check = read_header(&self.home)?;
            let k = crypto::derive_key(password.as_bytes(), &check.kdf)?;
            let dk = crypto::open(&k, HEADER_AAD, &hex::decode(&check.wrapped_key)?)?;
            ensure!(crypto::ct_eq(&dk, self.key.as_ref()), "upgraded header does not open");
            Ok(())
        })();
        if let Err(e) = res {
            fs::copy(&backup, &path).context("restoring vault.json from backup")?;
            let _ = fs::remove_file(&backup);
            return Err(e);
        }
        let _ = fs::remove_file(&backup);
        let new = read_header(&self.home)?.kdf;
        self.audit("kdf_upgraded", format!("Argon2id {} MiB, t={} (was {} MiB, t={})", new.m_kib / 1024, new.t, old.kdf.m_kib / 1024, old.kdf.t))
    }

    fn open_with_key(home: &Path, dk: &[u8], lock: File) -> Result<Vault> {
        ensure!(dk.len() == KEY_LEN, "corrupt vault header");
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(dk);
        let sealed = fs::read(home.join("state.enc")).context("vault state missing")?;
        let pt = crypto::open(&key, STATE_AAD, &sealed)?;
        let state: State = serde_json::from_slice(&pt).context("corrupt vault state")?;
        let mut v = Vault { home: home.to_path_buf(), key, state, _lock: lock, on_notice: None };
        v.reconcile_audit().context("AUDIT LOG FAILED VERIFICATION")?;
        v.migrate()?;
        Ok(v)
    }

    pub fn save(&self) -> Result<()> {
        let json = Zeroizing::new(serde_json::to_vec(&self.state)?);
        let sealed = crypto::seal(&self.key, STATE_AAD, &json)?;
        atomic_write(&self.home.join("state.enc"), &sealed)
    }

    pub fn change_password(&self, new_password: &str) -> Result<()> {
        crypto::check_password_strength(new_password)?;
        let mut header = read_header(&self.home)?;
        let kdf = KdfParams::new_default();
        let pw_key = crypto::derive_key(new_password.as_bytes(), &kdf)?;
        header.wrapped_key = hex::encode(crypto::seal(&pw_key, HEADER_AAD, self.key.as_ref())?);
        header.kdf = kdf;
        write_header(&self.home, &header)
    }

    /// Whether this vault has a recovery phrase (readable while locked).
    pub fn has_recovery(home: &Path) -> bool {
        read_header(home).is_ok_and(|h| h.recovery.is_some())
    }

    /// Make a new 12-word recovery phrase. Any earlier phrase stops working.
    /// The phrase is returned once and never stored; only a key derived from it wraps the data key.
    pub fn new_recovery_phrase(&mut self) -> Result<Zeroizing<String>> {
        let phrase = new_phrase()?;
        self.set_recovery_phrase(&phrase)?;
        Ok(phrase)
    }

    /// Make the given phrase (from [`generate_recovery_phrase`]) the vault's recovery phrase.
    pub fn set_recovery_phrase(&mut self, phrase: &str) -> Result<()> {
        let phrase = normalize_phrase(phrase)?;
        let mut header = read_header(&self.home)?;
        let replaced = header.recovery.is_some();
        let kdf = KdfParams::new_default();
        let rk = crypto::derive_key(phrase.as_bytes(), &kdf)?;
        let wrapped = crypto::seal(&rk, RECOVERY_AAD, self.key.as_ref())?;
        header.recovery = Some(RecoveryWrap { kdf, wrapped_key: hex::encode(wrapped), created: now() });
        write_header(&self.home, &header)?;
        self.audit(
            if replaced { "recovery_phrase_replaced" } else { "recovery_phrase_created" },
            if replaced { "the old phrase no longer works".into() } else { "12-word phrase".into() },
        )
    }

    // ---------- Touch ID (macOS) ----------

    /// Whether Touch ID unlock is turned on for the vault at `home` (readable while locked).
    pub fn has_touch_id(home: &Path) -> bool {
        (crate::touchid::supported() || cfg!(test)) && read_header(home).is_ok_and(|h| h.touchid.is_some())
    }

    pub fn touch_id_enabled(&self) -> bool {
        read_header(&self.home).is_ok_and(|h| h.touchid.is_some())
    }

    /// Turn on Touch ID unlock. Asks for the password again so an unattended, unlocked
    /// session can't quietly add a second way in.
    pub fn enable_touch_id(&mut self, password: &str) -> Result<()> {
        self.check_password(password)?;
        let mut header = read_header(&self.home)?;
        if let Some(old) = &header.touchid {
            let _ = crate::touchid::remove(&old.account);
        }
        let account = hex::encode(crypto::random_bytes::<16>());
        let k = crypto::random_key();
        crate::touchid::store(&account, k.as_ref())?;
        let wrapped = crypto::seal(&k, TOUCHID_AAD, self.key.as_ref())?;
        header.touchid = Some(TouchIdWrap { account: account.clone(), wrapped_key: hex::encode(wrapped), created: now() });
        if let Err(e) = write_header(&self.home, &header) {
            let _ = crate::touchid::remove(&account);
            return Err(e);
        }
        self.audit("touchid_enabled", "Touch ID unlock turned on for this Mac".into())
    }

    /// Turn off Touch ID unlock: removes the keychain item and the wrapped key.
    pub fn disable_touch_id(&mut self) -> Result<()> {
        let mut header = read_header(&self.home)?;
        let Some(t) = header.touchid.take() else { return Ok(()) };
        write_header(&self.home, &header)?;
        let _ = crate::touchid::remove(&t.account);
        self.audit("touchid_disabled", "Touch ID unlock turned off".into())
    }

    /// Unlock with Touch ID. macOS shows the Touch ID prompt while this runs.
    pub fn unlock_touch_id(home: &Path) -> Result<Vault> {
        ensure!(Self::exists(home), "no vault at {}", home.display());
        let header = read_header(home)?;
        let t = header.touchid.clone().ok_or_else(|| anyhow!("Touch ID unlock is not turned on; use your password"))?;
        let lock = take_lock(home)?;
        let k = crate::touchid::load(&t.account)?;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&k);
        let dk = crypto::open(&key, TOUCHID_AAD, &hex::decode(&t.wrapped_key)?)
            .map_err(|_| anyhow!("the Touch ID key doesn't match this vault; use your password"))?;
        let mut v = Self::open_with_key(home, &dk, lock)?;
        v.audit("vault_unlocked_touchid", "unlocked with Touch ID".into())?;
        Ok(v)
    }

    /// Check the password without reopening the vault (for confirming sensitive actions).
    pub fn check_password(&self, password: &str) -> Result<()> {
        let header = read_header(&self.home)?;
        let pw_key = crypto::derive_key(password.as_bytes(), &header.kdf)?;
        crypto::open(&pw_key, HEADER_AAD, &hex::decode(&header.wrapped_key)?).map_err(|_| anyhow!("wrong password"))?;
        Ok(())
    }

    /// Open the vault with its recovery phrase and set a new password.
    pub fn recover(home: &Path, phrase: &str, new_password: &str) -> Result<Vault> {
        ensure!(Self::exists(home), "no vault at {}", home.display());
        crypto::check_password_strength(new_password)?;
        let phrase = normalize_phrase(phrase)?;
        let lock = take_lock(home)?;
        let header = read_header(home)?;
        let rec = header.recovery.clone().ok_or_else(|| anyhow!("this vault has no recovery phrase"))?;
        let rk = crypto::derive_key(phrase.as_bytes(), &rec.kdf)?;
        let dk = crypto::open(&rk, RECOVERY_AAD, &hex::decode(&rec.wrapped_key)?)
            .map_err(|_| anyhow!("that recovery phrase doesn't belong to this vault"))?;
        let mut v = Self::open_with_key(home, &dk, lock)?;
        v.change_password(new_password)?;
        // Recovery is for a forgotten or exposed password: start Touch ID over too.
        if v.touch_id_enabled() {
            v.disable_touch_id()?;
        }
        if rec.kdf.needs_upgrade() {
            // The phrase is only known now, so this is when its wrap moves to current settings.
            let kdf = KdfParams::new_default();
            let rk = crypto::derive_key(phrase.as_bytes(), &kdf)?;
            let mut h = read_header(home)?;
            h.recovery = Some(RecoveryWrap { kdf, wrapped_key: hex::encode(crypto::seal(&rk, RECOVERY_AAD, v.key.as_ref())?), created: rec.created });
            write_header(home, &h)?;
        }
        v.audit("vault_recovered", "password reset with the recovery phrase".into())?;
        Ok(v)
    }

    pub fn secret_key(&self) -> Result<SecretKey> {
        let arr = self.state.identity.bytes::<32>().context("corrupt identity")?;
        Ok(SecretKey::from_bytes(&arr))
    }

    pub fn me(&self) -> String {
        self.secret_key().map(|k| k.public().to_string()).unwrap_or_default()
    }

    // ---------- trusted devices ----------

    pub fn is_trusted(&self, id: &str) -> bool {
        self.state.devices.contains_key(id)
    }

    pub fn trust(&mut self, id: &str, name: &str) -> Result<()> {
        let name = valid_name(name).unwrap_or_else(|_| "Unnamed device".into());
        self.state.devices.insert(id.to_string(), Device { name: name.clone(), trusted_since: now() });
        self.audit("device_trusted", format!("{name} ({})", short(id)))?;
        self.resend_to(id);
        self.save()
    }

    /// After pairing (again) with a device, send it what it may have missed: for directories this
    /// device owns, the membership and every file; for directories it owns, the files this device
    /// wrote. Versions it already has are skipped on its side, so this is cheap.
    fn resend_to(&mut self, peer: &str) {
        let me = self.me();
        let dirs: Vec<(String, String)> = self
            .state
            .dirs
            .iter()
            .filter(|(_, d)| d.kind == DirKind::Shared && d.members.contains_key(peer) && d.members.contains_key(&me))
            .map(|(k, d)| (k.clone(), d.owner.clone()))
            .collect();
        for (dir, owner) in dirs {
            if owner == me {
                self.queue(Outgoing::Invite { peer: peer.to_string(), dir: dir.clone() });
            }
            let files: Vec<String> =
                self.state.files.iter().filter(|(_, f)| f.dir == dir && (owner == me || (owner == peer && f.author == me))).map(|(k, _)| k.clone()).collect();
            for f in files {
                self.queue(Outgoing::File { peer: peer.to_string(), file: f });
            }
        }
    }

    pub fn untrust(&mut self, id: &str) -> Result<()> {
        let d = self.state.devices.remove(id).ok_or_else(|| anyhow!("not a trusted device"))?;
        self.state.outbox.retain(|o| o.peer() != id);
        self.audit("device_removed", format!("{} ({})", d.name, short(id)))?;
        self.save()
    }

    pub fn device_label(&self, id: &str) -> String {
        if id == self.me() {
            return format!("{} (this device)", self.state.device_name);
        }
        if let Some(d) = self.state.devices.get(id) {
            return d.name.clone();
        }
        // Not paired with us: use the name the directory owner gave, marked as not verified by us.
        self.state
            .dirs
            .values()
            .find_map(|d| d.member_names.get(id).cloned())
            .map(|n| format!("{n} (via owner)"))
            .unwrap_or_else(|| short(id))
    }

    // ---------- directories ----------

    pub fn find_dir(&self, name_or_id: &str) -> Result<String> {
        if self.state.dirs.contains_key(name_or_id) {
            return Ok(name_or_id.to_string());
        }
        let hits: Vec<_> = self.state.dirs.iter().filter(|(_, d)| d.name == name_or_id).map(|(k, _)| k.clone()).collect();
        match hits.len() {
            1 => Ok(hits[0].clone()),
            0 => bail!("no directory named '{name_or_id}'"),
            _ => bail!("several directories are named '{name_or_id}'; use its id"),
        }
    }

    pub fn create_dir(&mut self, name: &str) -> Result<String> {
        let name = valid_name(name)?;
        let me = self.me();
        let id = hex::encode(crypto::random_bytes::<16>());
        let mut members = BTreeMap::new();
        members.insert(me.clone(), Role::Owner);
        // A new directory is personal until its owner shares it with someone.
        self.state.dirs.insert(id.clone(), Dir { name: name.clone(), kind: DirKind::Personal, owner: me, members, created: now(), folders: BTreeSet::new(), member_names: BTreeMap::new(), former: BTreeSet::new() });
        self.audit("directory_created", name)?;
        self.save()?;
        Ok(id)
    }

    fn require_owner(&self, dir: &str) -> Result<&Dir> {
        let d = self.state.dirs.get(dir).ok_or_else(|| anyhow!("unknown directory"))?;
        ensure!(d.owner == self.me(), "only the directory owner can change members");
        ensure!(
            dir != self.state.main_dir,
            "'{}' always stays on this computer; share a file or folder from it instead",
            d.name
        );
        Ok(d)
    }

    /// Whether a directory can be shared by this device (owned, and not the main personal vault).
    pub fn can_share(&self, dir: &str) -> bool {
        self.require_owner(dir).is_ok()
    }

    fn queue(&mut self, item: Outgoing) {
        if !self.state.outbox.contains(&item) {
            self.state.outbox.push(item);
            crate::net::kick();
        }
    }

    fn queue_invite_to_all(&mut self, dir: &str) {
        let me = self.me();
        let peers: Vec<String> = self.state.dirs[dir].members.keys().filter(|m| **m != me).cloned().collect();
        for p in peers {
            self.queue(Outgoing::Invite { peer: p, dir: dir.to_string() });
        }
    }

    pub fn add_member(&mut self, dir: &str, device: &str, role: Role) -> Result<()> {
        self.require_owner(dir)?;
        ensure!(self.is_trusted(device), "pair with that device first (`movv pair`)");
        ensure!(role != Role::Owner, "a directory has exactly one owner");
        let d = self.state.dirs.get_mut(dir).unwrap();
        let first_share = d.kind == DirKind::Personal;
        d.kind = DirKind::Shared;
        if d.members.get(device).is_some_and(|r| r.can_write()) && !role.can_write() {
            d.former.insert(device.to_string());
        }
        if role.can_write() {
            d.former.remove(device);
        }
        d.members.insert(device.to_string(), role);
        if first_share {
            let dname = d.name.clone();
            self.audit("directory_shared", format!("{dname} is no longer personal"))?;
        }
        self.queue_invite_to_all(dir);
        let files: Vec<String> = self.state.files.iter().filter(|(_, f)| f.dir == dir).map(|(k, _)| k.clone()).collect();
        for f in files {
            self.queue(Outgoing::File { peer: device.to_string(), file: f });
        }
        let dname = self.state.dirs[dir].name.clone();
        self.audit("member_added", format!("{} as {:?} in {dname}", self.device_label(device), role))?;
        self.save()
    }

    pub fn remove_member(&mut self, dir: &str, device: &str) -> Result<()> {
        self.require_owner(dir)?;
        ensure!(device != self.me(), "the owner can't be removed");
        let removed = self.state.dirs.get_mut(dir).unwrap().members.remove(device);
        ensure!(removed.is_some(), "that device is not a member");
        if removed.is_some_and(|r| r.can_write()) {
            self.state.dirs.get_mut(dir).unwrap().former.insert(device.to_string());
        }
        self.state.outbox.retain(|o| !(o.peer() == device && matches!(o, Outgoing::File { .. })));
        self.queue_invite_to_all(dir);
        self.queue(Outgoing::Invite { peer: device.to_string(), dir: dir.to_string() });
        let dname = self.state.dirs[dir].name.clone();
        self.audit("member_removed", format!("{} from {dname}", self.device_label(device)))?;
        self.save()
    }

    /// Apply a directory update received from `sender`. Only the directory's owner may send one.
    pub fn apply_invite(&mut self, sender: &str, dir_id: &str, name: &str, owner: &str, members: BTreeMap<String, Role>) -> Result<()> {
        self.apply_invite_named(sender, dir_id, name, owner, members, BTreeMap::new(), BTreeSet::new(), BTreeSet::new())
    }

    /// Names of a directory's members, as this device would show them (for sending to members).
    pub fn member_names(&self, dir: &str) -> BTreeMap<String, String> {
        let Some(d) = self.state.dirs.get(dir) else { return BTreeMap::new() };
        let me = self.me();
        d.members
            .keys()
            .map(|m| {
                let n = if *m == me { self.state.device_name.clone() } else { self.state.devices.get(m).map(|x| x.name.clone()).unwrap_or_default() };
                (m.clone(), n)
            })
            .filter(|(_, n)| !n.is_empty())
            .collect()
    }

    #[allow(clippy::too_many_arguments)]
    pub fn apply_invite_named(
        &mut self,
        sender: &str,
        dir_id: &str,
        name: &str,
        owner: &str,
        members: BTreeMap<String, Role>,
        names: BTreeMap<String, String>,
        folders: BTreeSet<String>,
        former: BTreeSet<String>,
    ) -> Result<()> {
        ensure!(sender == owner, "directory updates must come from its owner");
        ensure!(members.get(owner) == Some(&Role::Owner), "invalid membership list");
        ensure!(members.values().filter(|r| **r == Role::Owner).count() == 1, "invalid membership list");
        ensure!(members.len() <= 256, "too many members");
        ensure!(members.keys().all(|m| m.parse::<PublicKey>().is_ok()), "invalid device id in membership list");
        ensure!(dir_id.len() == 32 && dir_id.chars().all(|c| c.is_ascii_hexdigit()), "invalid directory id");
        let name = valid_name(name)?;
        let me = self.me();
        if let Some(existing) = self.state.dirs.get(dir_id) {
            ensure!(existing.owner == sender, "directory owner mismatch");
            ensure!(existing.kind == DirKind::Shared, "invalid directory");
        }
        if self.state.left_dirs.get(dir_id).is_some_and(|t| now() < t + 30 * 86_400) && members.contains_key(&me) {
            return Ok(()); // we left it; the owner hasn't processed that yet
        }
        if !members.contains_key(&me) {
            // We were removed: drop the directory and its local copies.
            if self.state.dirs.remove(dir_id).is_some() {
                let ids: Vec<String> = self.state.files.iter().filter(|(_, f)| f.dir == dir_id).map(|(k, _)| k.clone()).collect();
                for id in ids {
                    self.delete_file_inner(&id)?;
                }
                self.audit("removed_from_directory", format!("{name} by {}", self.device_label(sender)))?;
                self.save()?;
            }
            return Ok(());
        }
        let is_new = !self.state.dirs.contains_key(dir_id);
        // Keep the owner's folders (empty ones included, so the structure matches) plus any this
        // device made itself. Folder names are checked like everything else from other devices.
        let mut folders_here = self.state.dirs.get(dir_id).map(|d| d.folders.clone()).unwrap_or_default();
        for f in folders.iter().take(10_000) {
            if let Ok(f) = valid_folder(f)
                && !f.is_empty()
            {
                folders_here.insert(f);
            }
        }
        let folders = folders_here;
        let former: BTreeSet<String> = former.into_iter().filter(|m| m.parse::<PublicKey>().is_ok() && !members.contains_key(m)).take(1024).collect();
        let created = self.state.dirs.get(dir_id).map(|d| d.created).unwrap_or_else(now);
        let member_names: BTreeMap<String, String> = names
            .into_iter()
            .filter(|(k, _)| members.contains_key(k))
            .filter_map(|(k, n)| valid_name(&n).ok().map(|n| (k, n.chars().take(60).collect())))
            .collect();
        self.state.dirs.insert(
            dir_id.to_string(),
            Dir { name: name.clone(), kind: DirKind::Shared, owner: owner.to_string(), members, created, folders, member_names, former },
        );
        let ev = if is_new { "directory_joined" } else { "directory_updated" };
        self.audit(ev, format!("{name} from {}", self.device_label(sender)))?;
        self.save()
    }

    /// Delete a directory from this device. The owner of a shared directory removes it for every
    /// member; a member leaves it instead. "My vault" can't be deleted.
    pub fn delete_dir(&mut self, dir: &str) -> Result<()> {
        ensure!(dir != self.state.main_dir, "My vault can't be deleted");
        let d = self.state.dirs.get(dir).cloned().ok_or_else(|| anyhow!("unknown directory"))?;
        let me = self.me();
        let ids: Vec<String> = self.state.files.iter().filter(|(_, f)| f.dir == dir).map(|(k, _)| k.clone()).collect();
        for id in &ids {
            self.delete_file_inner(id)?;
            self.state.partials.remove(id);
        }
        self.state.outbox.retain(|o| !matches!(o, Outgoing::Invite { dir: x, .. } if x == dir));
        self.state.dirs.remove(dir);
        if d.kind == DirKind::Shared && d.owner == me {
            for m in d.members.keys().filter(|m| **m != me) {
                self.queue(Outgoing::DirGone { peer: m.clone(), dir: dir.to_string(), name: d.name.clone() });
            }
            self.audit("directory_deleted", format!("{} with {} file(s), for every member", d.name, ids.len()))?;
        } else if d.kind == DirKind::Shared {
            self.state.left_dirs.insert(dir.to_string(), now());
            self.queue(Outgoing::Leave { peer: d.owner.clone(), dir: dir.to_string() });
            self.audit("directory_left", format!("{} ({} local copies removed)", d.name, ids.len()))?;
        } else {
            self.audit("directory_deleted", format!("{} with {} file(s)", d.name, ids.len()))?;
        }
        self.save()
    }

    /// A member told the owner they left.
    pub fn receive_leave(&mut self, sender: &str, dir: &str) -> Result<()> {
        let me = self.me();
        let Some(d) = self.state.dirs.get_mut(dir) else { return Ok(()) };
        ensure!(d.owner == me, "only the owner handles members leaving");
        if d.members.remove(sender).is_none() {
            return Ok(());
        }
        let name = d.name.clone();
        self.state.outbox.retain(|o| !(o.peer() == sender && matches!(o, Outgoing::File { .. } | Outgoing::Invite { .. })));
        self.queue_invite_to_all(dir);
        let who = self.person(sender);
        self.audit("member_left", format!("{who} left {name}"))?;
        self.notice("changed", format!("{who} left {name}"), name.clone(), None, Some(dir.to_string()));
        self.save()
    }

    /// Delete a folder and everything in it from this device.
    pub fn delete_folder(&mut self, dir: &str, folder: &str) -> Result<usize> {
        self.require_write(dir)?;
        let folder = valid_folder(folder)?;
        ensure!(!folder.is_empty(), "choose a folder");
        let inside = |f: &str| f == folder || f.starts_with(&format!("{folder}/"));
        let gone: Vec<(String, u64)> =
            self.state.files.iter().filter(|(_, f)| f.dir == dir && inside(&f.folder)).map(|(k, f)| (k.clone(), f.version)).collect();
        let ids: Vec<String> = gone.iter().map(|(k, _)| k.clone()).collect();
        for id in &ids {
            self.delete_file_inner(id)?;
        }
        self.state.dirs.get_mut(dir).ok_or_else(|| anyhow!("unknown directory"))?.folders.retain(|f| !inside(f));
        let dname = self.state.dirs[dir].name.clone();
        if self.deletes_for_everyone(dir) {
            for (id, v) in &gone {
                self.remember_deleted(id, dir, *v);
            }
            let r = self.make_removal(dir, gone, &folder);
            let n = self.queue_removal(dir, r, &[]);
            self.audit("folder_deleted", format!("{folder} in {dname} with {} file(s), for everyone ({n} device(s) to tell)", ids.len()))?;
        } else {
            self.audit("folder_deleted", format!("{folder} in {dname} with {} file(s) (this device only)", ids.len()))?;
        }
        self.save()?;
        Ok(ids.len())
    }

    pub fn role_of(&self, dir: &str, device: &str) -> Option<Role> {
        self.state.dirs.get(dir).and_then(|d| d.members.get(device).copied())
    }

    // ---------- files ----------

    /// Bring files from older versions of movv up to date (author and signature fields).
    fn migrate(&mut self) -> Result<()> {
        let me = self.me();
        let mut changed = false;
        if self.state.main_dir.is_empty() {
            let first = self.state.dirs.iter().filter(|(_, d)| d.kind == DirKind::Personal).min_by_key(|(_, d)| d.created).map(|(k, _)| k.clone());
            if let Some(id) = first {
                self.state.main_dir = id;
                changed = true;
            }
        }
        let ids: Vec<String> = self.state.files.keys().cloned().collect();
        for id in ids {
            let f = self.state.files[&id].clone();
            if f.author.is_empty() {
                let author = f.edited_by.clone().unwrap_or_else(|| f.added_by.clone());
                self.state.files.get_mut(&id).unwrap().author = author;
                changed = true;
            }
            if self.state.files[&id].sig.is_empty() && self.state.files[&id].author == me {
                let sig = self.sign_version(&id)?;
                self.state.files.get_mut(&id).unwrap().sig = sig;
                changed = true;
            }
        }
        if changed {
            self.save()?;
        }
        Ok(())
    }

    fn blob_path(&self, id: &str) -> PathBuf {
        self.home.join("blobs").join(id)
    }

    fn recv_path(&self, id: &str) -> PathBuf {
        self.home.join("blobs").join(format!("{id}.recv"))
    }

    pub fn find_file(&self, dir: &str, folder: &str, name: &str) -> Result<String> {
        let folder = valid_folder(folder)?;
        let hits: Vec<_> =
            self.state.files.iter().filter(|(_, f)| f.dir == dir && f.folder == folder && f.name == name).map(|(k, _)| k.clone()).collect();
        match hits.len() {
            1 => Ok(hits[0].clone()),
            0 => bail!("no file named '{}' there", join_folder(&folder, name)),
            _ => bail!("several files are named '{name}'"),
        }
    }

    /// Find a file by its path inside a directory, like "Photos/2026/a.jpg".
    pub fn find_path(&self, dir: &str, path: &str) -> Result<String> {
        let (folder, name) = split_path(path);
        self.find_file(dir, &folder, &name)
    }

    /// Every folder in a directory: folders that hold files (and their parents) plus empty ones made here.
    pub fn folders(&self, dir: &str) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        let mut add = |f: &str| {
            let mut acc = String::new();
            for part in f.split('/').filter(|p| !p.is_empty()) {
                acc = join_folder(&acc, part);
                out.insert(acc.clone());
            }
        };
        for f in self.state.files.values().filter(|f| f.dir == dir) {
            add(&f.folder);
        }
        if let Some(d) = self.state.dirs.get(dir) {
            for f in &d.folders {
                add(f);
            }
        }
        out
    }

    pub fn create_folder(&mut self, dir: &str, folder: &str) -> Result<String> {
        self.require_write(dir)?;
        let folder = valid_folder(folder)?;
        ensure!(!folder.is_empty(), "give the folder a name");
        ensure!(!self.folders(dir).contains(&folder), "that folder already exists");
        self.state.dirs.get_mut(dir).ok_or_else(|| anyhow!("unknown directory"))?.folders.insert(folder.clone());
        let dname = self.state.dirs[dir].name.clone();
        // The owner's folder list goes out with directory updates, so members see it (empty too).
        if self.state.dirs[dir].kind == DirKind::Shared && self.state.dirs[dir].owner == self.me() {
            self.queue_invite_to_all(dir);
        }
        self.audit("folder_created", format!("{folder} in {dname}"))?;
        Ok(folder)
    }

    /// Sign the current version of a file as this device.
    fn sign_version(&self, id: &str) -> Result<String> {
        let f = &self.state.files[id];
        let digest = file_digest(&f.dir, id, &f.folder, &f.name, f.size, &f.blake3, f.version, &f.author);
        Ok(hex::encode(self.secret_key()?.sign(&digest).to_bytes()))
    }

    fn stamp_mine(&mut self, id: &str) -> Result<()> {
        let me = self.me();
        self.state.files.get_mut(id).unwrap().author = me;
        let sig = self.sign_version(id)?;
        self.state.files.get_mut(id).unwrap().sig = sig;
        Ok(())
    }

    fn new_meta(&self, dir: &str, folder: &str, name: &str, size: u64, blake3_hex: String, key: String) -> FileMeta {
        let me = self.me();
        FileMeta {
            dir: dir.to_string(),
            name: name.to_string(),
            size,
            blake3: blake3_hex,
            key: key.into(),
            fmt: crypto::BLOB_V2,
            added_by: me.clone(),
            added_at: now(),
            expires_at: None,
            version: 1,
            edited_by: None,
            edited_at: None,
            folder: folder.to_string(),
            author: me,
            sig: String::new(),
            delivered_to: BTreeSet::new(),
            delivered_noticed: false,
            expiry_warned: false,
        }
    }

    /// Encrypt a local file into the vault, in `folder` ("" for the top level).
    pub fn add_file(&mut self, dir: &str, folder: &str, path: &Path) -> Result<String> {
        let job = self.prepare_add(dir, folder, path)?;
        let ready = job.run()?;
        self.commit_add(ready)
    }

    /// First step of adding a file: checks, and a new id, key and temporary name. Quick.
    pub fn prepare_add(&self, dir: &str, folder: &str, path: &Path) -> Result<AddJob> {
        self.require_write(dir)?;
        let folder = valid_folder(folder)?;
        let name = valid_name(&path.file_name().ok_or_else(|| anyhow!("not a file"))?.to_string_lossy())?;
        ensure!(self.find_file(dir, &folder, &name).is_err(), "a file named '{name}' already exists there");
        let id = hex::encode(crypto::random_bytes::<16>());
        Ok(AddJob {
            tmp: self.blob_path(&format!("{id}.part")),
            id,
            key: crypto::random_key(),
            dir: dir.to_string(),
            folder,
            name,
            src: path.to_path_buf(),
            limit: self.state.settings.max_file_bytes,
        })
    }

    /// Last step of adding a file: put the encrypted copy in place and record it. Quick.
    pub fn commit_add(&mut self, ready: AddReady) -> Result<String> {
        let AddReady { job, size, hash } = ready;
        let res = (|| -> Result<()> {
            self.require_write(&job.dir)?;
            ensure!(self.find_file(&job.dir, &job.folder, &job.name).is_err(), "a file named '{}' already exists there", job.name);
            fs::rename(&job.tmp, self.blob_path(&job.id))?;
            Ok(())
        })();
        if let Err(e) = res {
            let _ = fs::remove_file(&job.tmp);
            return Err(e);
        }
        let id = job.id.clone();
        let meta = self.new_meta(&job.dir, &job.folder, &job.name, size, hash, hex::encode(job.key.as_ref()));
        self.state.files.insert(id.clone(), meta);
        self.stamp_mine(&id)?;
        let dname = self.state.dirs[&job.dir].name.clone();
        self.queue_file_to_members(&job.dir, &id, &[]);
        self.audit("file_added", format!("{} ({size} bytes) to {dname}", join_folder(&job.folder, &job.name)))?;
        self.save()?;
        Ok(id)
    }

    /// Add a whole folder from this computer, keeping its structure. Symbolic links are skipped.
    pub fn add_tree(&mut self, dir: &str, folder: &str, root: &Path) -> Result<usize> {
        self.require_write(dir)?;
        let plan = plan_tree(folder, root)?;
        let mut n = 0;
        for (into, path) in &plan.files {
            let name = path.file_name().map(|x| x.to_string_lossy().to_string()).unwrap_or_default();
            if self.find_file(dir, into, &name).is_err() {
                self.add_file(dir, into, path)?;
                n += 1;
            }
        }
        self.add_folders(dir, &plan.empty)?;
        Ok(n)
    }

    /// Record (possibly empty) folders in a directory.
    pub fn add_folders(&mut self, dir: &str, folders: &[String]) -> Result<()> {
        self.require_write(dir)?;
        let d = self.state.dirs.get_mut(dir).ok_or_else(|| anyhow!("unknown directory"))?;
        for f in folders {
            d.folders.insert(f.clone());
        }
        if !folders.is_empty() && self.state.dirs[dir].kind == DirKind::Shared && self.state.dirs[dir].owner == self.me() {
            self.queue_invite_to_all(dir);
        }
        self.save()
    }

    /// Queue a file for every member of a shared directory that this device has paired with.
    fn queue_file_to_members(&mut self, dir: &str, file: &str, except: &[&str]) {
        let me = self.me();
        if self.state.dirs.get(dir).is_none_or(|d| d.kind != DirKind::Shared) {
            return;
        }
        let peers: Vec<String> = self.state.dirs[dir]
            .members
            .keys()
            .filter(|m| **m != me && self.is_trusted(m) && !except.contains(&m.as_str()))
            .cloned()
            .collect();
        for p in peers {
            self.queue(Outgoing::File { peer: p, file: file.to_string() });
        }
    }

    fn require_write(&self, dir: &str) -> Result<()> {
        let role = self.role_of(dir, &self.me()).ok_or_else(|| anyhow!("you are not a member of that directory"))?;
        ensure!(role.can_write(), "you have view-only access to that directory");
        Ok(())
    }

    /// Encrypt bytes from memory into a new blob. Returns (key hex, blake3 hex, size).
    fn write_blob(&self, id: &str, data: &[u8]) -> Result<(String, String, u64)> {
        let key = crypto::random_key();
        let tmp = self.blob_path(&format!("{id}.part"));
        let aad = crypto::blob_aad(crypto::BLOB_V2, id, data.len() as u64)?;
        let res = crypto::encrypt_stream(&key, &aad, data, BufWriter::new(private_file(&tmp)?));
        if let Err(e) = res {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        fs::rename(&tmp, self.blob_path(id))?;
        Ok((hex::encode(key.as_ref()), blake3::hash(data).to_hex().to_string(), data.len() as u64))
    }

    /// Re-encrypt one stored file into another directory under a new id and key.
    /// The plaintext only passes through memory, one chunk at a time.
    fn check_target(&self, from_dir: &str, to_dir: &str, to_folder: &str, remove_original: bool) -> Result<String> {
        self.require_write(to_dir)?;
        if remove_original {
            self.require_write(from_dir)?;
        }
        valid_folder(to_folder)
    }

    /// Copy (or move) a file into another directory, e.g. from "My vault" into a shared one.
    pub fn copy_file(&mut self, id: &str, to_dir: &str, to_folder: &str, remove_original: bool) -> Result<String> {
        let ready = self.plan_copy_file(id, to_dir, to_folder, remove_original)?.run()?;
        self.commit_copy_ids(ready)?.pop().ok_or_else(|| anyhow!("nothing was copied"))
    }

    /// Copy (or move) a folder and everything in it into another directory.
    /// With `keep_name` the folder itself is recreated there; without it only its contents are.
    /// An empty `folder` means the whole directory.
    pub fn copy_folder(&mut self, dir: &str, folder: &str, to_dir: &str, to_folder: &str, keep_name: bool, remove_original: bool) -> Result<usize> {
        let ready = self.plan_copy_folder(dir, folder, to_dir, to_folder, keep_name, remove_original)?.run()?;
        self.commit_copy(ready)
    }

    /// First step of copying one file: checks, new ids and keys. Quick; the re-encryption
    /// (`CopyPlan::run`) runs without holding the vault.
    pub fn plan_copy_file(&self, id: &str, to_dir: &str, to_folder: &str, remove_original: bool) -> Result<CopyPlan> {
        let f = self.state.files.get(id).cloned().ok_or_else(|| anyhow!("unknown file"))?;
        let to_folder = self.check_target(&f.dir, to_dir, to_folder, remove_original)?;
        ensure!(self.role_of(&f.dir, &self.me()).is_some(), "you are not a member of that directory");
        ensure!(!(f.dir == to_dir && f.folder == to_folder), "the file is already there");
        ensure!(self.find_file(to_dir, &to_folder, &f.name).is_err(), "a file named '{}' already exists in {}", join_folder(&to_folder, &f.name), self.state.dirs[to_dir].name);
        let job = self.copy_job(id, &to_folder)?;
        let label = join_folder(&to_folder, &f.name);
        Ok(CopyPlan { from_dir: f.dir.clone(), to_dir: to_dir.to_string(), jobs: vec![job], folders: Vec::new(), remove_folder: None, remove_original, label, single: true })
    }

    /// First step of copying a folder (see `copy_folder`).
    pub fn plan_copy_folder(&self, dir: &str, folder: &str, to_dir: &str, to_folder: &str, keep_name: bool, remove_original: bool) -> Result<CopyPlan> {
        let folder = valid_folder(folder)?;
        let to_folder = self.check_target(dir, to_dir, to_folder, remove_original)?;
        ensure!(self.role_of(dir, &self.me()).is_some(), "you are not a member of that directory");
        let base = if keep_name { split_path(&folder).1 } else { String::new() };
        let dest_root = join_folder(&to_folder, &base);
        let inside = |f: &str| folder.is_empty() || f == folder || f.starts_with(&format!("{folder}/"));
        if dir == to_dir {
            ensure!(!inside(&dest_root), "a folder can't be copied into itself");
        }
        ensure!(base.is_empty() || !self.folders(to_dir).contains(&dest_root), "a folder named '{base}' already exists there");
        let rel = |f: &str| -> String {
            if folder.is_empty() { f.to_string() } else { f.strip_prefix(&folder).unwrap_or("").trim_start_matches('/').to_string() }
        };
        let files: Vec<(String, String, String)> = self
            .state
            .files
            .iter()
            .filter(|(_, f)| f.dir == dir && inside(&f.folder))
            .map(|(k, f)| (k.clone(), join_folder(&dest_root, &rel(&f.folder)), f.name.clone()))
            .collect();
        ensure!(files.len() <= 10_000, "that folder has more than 10,000 files");
        for (_, dest, name) in &files {
            ensure!(self.find_file(to_dir, dest, name).is_err(), "'{}' already exists there", join_folder(dest, name));
        }
        let mut folders: Vec<String> = self.state.dirs[dir].folders.iter().filter(|f| inside(f)).map(|f| join_folder(&dest_root, &rel(f))).filter(|m| !m.is_empty()).collect();
        if !dest_root.is_empty() && files.is_empty() {
            folders.push(dest_root.clone());
        }
        let jobs = files.iter().map(|(id, dest, _)| self.copy_job(id, dest)).collect::<Result<Vec<_>>>()?;
        let label = if folder.is_empty() { "everything".to_string() } else { folder.clone() };
        Ok(CopyPlan {
            from_dir: dir.to_string(),
            to_dir: to_dir.to_string(),
            jobs,
            folders,
            remove_folder: remove_original.then(|| folder.clone()),
            remove_original,
            label,
            single: false,
        })
    }

    fn copy_job(&self, id: &str, dest: &str) -> Result<CopyJob> {
        let f = &self.state.files[id];
        let new = hex::encode(crypto::random_bytes::<16>());
        Ok(CopyJob {
            src: id.to_string(),
            src_version: f.version,
            src_hash: f.blake3.clone(),
            blob: self.open_blob(id)?,
            name: f.name.clone(),
            size: f.size,
            dest: dest.to_string(),
            tmp: self.blob_path(&format!("{new}.part")),
            new,
            key: crypto::random_key(),
        })
    }

    /// Last step of a copy or move: check that nothing changed meanwhile, then put the new
    /// copies in place (and, for a move, delete the originals, for everyone if shared). Quick.
    pub fn commit_copy(&mut self, ready: CopyReady) -> Result<usize> {
        Ok(self.commit_copy_ids(ready)?.len())
    }

    /// `commit_copy`, returning the new copies' ids.
    fn commit_copy_ids(&mut self, ready: CopyReady) -> Result<Vec<String>> {
        let CopyReady { plan, hashes } = ready;
        let cleanup = |p: &CopyPlan| {
            for j in &p.jobs {
                let _ = fs::remove_file(&j.tmp);
            }
        };
        let check = (|| -> Result<()> {
            self.require_write(&plan.to_dir)?;
            if plan.remove_original {
                self.require_write(&plan.from_dir)?;
            }
            for j in &plan.jobs {
                ensure!(self.find_file(&plan.to_dir, &j.dest, &j.name).is_err(), "'{}' was created there meanwhile", join_folder(&j.dest, &j.name));
                if plan.remove_original {
                    let same = self.state.files.get(&j.src).is_some_and(|f| f.version == j.src_version);
                    ensure!(same, "'{}' changed or was removed while it was being moved; nothing was moved", j.name);
                }
            }
            Ok(())
        })();
        if let Err(e) = check {
            cleanup(&plan);
            return Err(e);
        }
        for (j, hash) in plan.jobs.iter().zip(&hashes) {
            fs::rename(&j.tmp, self.blob_path(&j.new))?;
            let meta = self.new_meta(&plan.to_dir, &j.dest, &j.name, j.size, hash.clone(), hex::encode(j.key.as_ref()));
            self.state.files.insert(j.new.clone(), meta);
            self.stamp_mine(&j.new)?;
            self.queue_file_to_members(&plan.to_dir, &j.new, &[]);
        }
        if !plan.folders.is_empty() {
            let me = self.me();
            let target = self.state.dirs.get_mut(&plan.to_dir).ok_or_else(|| anyhow!("unknown directory"))?;
            for f in &plan.folders {
                target.folders.insert(f.clone());
            }
            if target.kind == DirKind::Shared && target.owner == me {
                self.queue_invite_to_all(&plan.to_dir);
            }
        }
        if plan.remove_original {
            // A move deletes the originals the same way a delete does: for every member when the
            // source is a shared directory this device can edit.
            let gone: Vec<(String, u64)> = plan.jobs.iter().map(|j| (j.src.clone(), j.src_version)).collect();
            for (id, _) in &gone {
                self.delete_file_inner(id)?;
            }
            let folder = plan.remove_folder.clone().unwrap_or_default();
            if plan.remove_folder.is_some() {
                let inside = |f: &str| folder.is_empty() || f == folder || f.starts_with(&format!("{folder}/"));
                if let Some(d) = self.state.dirs.get_mut(&plan.from_dir) {
                    d.folders.retain(|f| !inside(f));
                }
            }
            if self.deletes_for_everyone(&plan.from_dir) && (!gone.is_empty() || !folder.is_empty()) {
                for (id, v) in &gone {
                    self.remember_deleted(id, &plan.from_dir, *v);
                }
                let r = self.make_removal(&plan.from_dir, gone, &folder);
                self.queue_removal(&plan.from_dir, r, &[]);
            }
        }
        let (from, to) = (self.state.dirs[&plan.from_dir].name.clone(), self.state.dirs[&plan.to_dir].name.clone());
        let what = match (plan.single, plan.remove_original) {
            (true, false) => "file_copied",
            (true, true) => "file_moved",
            (false, false) => "folder_copied",
            (false, true) => "folder_moved",
        };
        let detail = if plan.single { format!("{} from {from} to {to}", plan.label) } else { format!("{} from {from} to {to} ({} files)", plan.label, plan.jobs.len()) };
        self.audit(what, detail)?;
        self.save()?;
        Ok(plan.jobs.iter().map(|j| j.new.clone()).collect())
    }

    /// Create a text file (an .env, JSON, notes …) straight from memory; nothing unencrypted touches the disk.
    pub fn create_text_file(&mut self, dir: &str, folder: &str, name: &str, content: &str) -> Result<String> {
        self.require_write(dir)?;
        let folder = valid_folder(folder)?;
        let name = valid_name(name)?;
        ensure!(content.len() <= MAX_TEXT_BYTES, "text files are limited to 5 MB");
        ensure!(self.find_file(dir, &folder, &name).is_err(), "a file named '{name}' already exists there");
        let id = hex::encode(crypto::random_bytes::<16>());
        let (key, hash, size) = self.write_blob(&id, content.as_bytes())?;
        let meta = self.new_meta(dir, &folder, &name, size, hash, key);
        self.state.files.insert(id.clone(), meta);
        self.stamp_mine(&id)?;
        self.queue_file_to_members(dir, &id, &[]);
        let dname = self.state.dirs[dir].name.clone();
        self.audit("file_created", format!("{} in {dname}", join_folder(&folder, &name)))?;
        self.save()?;
        Ok(id)
    }

    /// Decrypt a text file into memory. Fails for binary files and files over 5 MB.
    pub fn read_text(&self, id: &str) -> Result<Zeroizing<String>> {
        let f = self.state.files.get(id).ok_or_else(|| anyhow!("unknown file"))?;
        ensure!(f.size as usize <= MAX_TEXT_BYTES, "this file is too large to open in the editor (5 MB limit)");
        let mut buf = Zeroizing::new(Vec::with_capacity(f.size as usize));
        self.read_file(id, &mut *buf)?;
        let text = std::str::from_utf8(&buf).map_err(|_| anyhow!("this file isn't text, so it can't be opened in the editor"))?;
        Ok(Zeroizing::new(text.to_string()))
    }

    /// Save new contents. `base_version` is the version the editor opened; if the file changed since
    /// (another member's edit arrived), the save is refused instead of silently overwriting it.
    pub fn update_text(&mut self, id: &str, content: &str, base_version: u64) -> Result<u64> {
        let f = self.state.files.get(id).ok_or_else(|| anyhow!("unknown file"))?.clone();
        self.require_write(&f.dir)?;
        ensure!(content.len() <= MAX_TEXT_BYTES, "text files are limited to 5 MB");
        if f.version != base_version {
            let who = f.edited_by.as_deref().map(|d| self.device_label(d)).unwrap_or_else(|| "another device".into());
            bail!("{who} changed this file while you were editing (now version {}). Copy your changes, reopen the file, and apply them again.", f.version);
        }
        let (key, hash, size) = self.write_blob(id, content.as_bytes())?;
        let me = self.me();
        let version = f.version + 1;
        let m = self.state.files.get_mut(id).unwrap();
        m.key = key.into();
        m.fmt = crypto::BLOB_V2;
        m.blake3 = hash;
        m.size = size;
        m.version = version;
        m.edited_by = Some(me);
        m.edited_at = Some(now());
        m.delivered_to.clear();
        m.delivered_noticed = false;
        self.stamp_mine(id)?;
        self.queue_file_to_members(&f.dir, id, &[]);
        let dname = self.state.dirs.get(&f.dir).map(|d| d.name.clone()).unwrap_or_default();
        self.audit("file_edited", format!("{} in {dname} (version {version})", join_folder(&f.folder, &f.name)))?;
        self.save()?;
        Ok(version)
    }

    // ---------- sending and receiving ----------

    /// The signed description of a file version to send to `peer`, or None if it shouldn't go there.
    pub fn outgoing(&self, file: &str, peer: &str) -> Option<Incoming> {
        let f = self.state.files.get(file)?;
        let d = self.state.dirs.get(&f.dir)?;
        if d.kind != DirKind::Shared || !d.members.contains_key(peer) || f.sig.is_empty() {
            return None;
        }
        Some(Incoming {
            file: file.to_string(),
            dir: f.dir.clone(),
            folder: f.folder.clone(),
            name: f.name.clone(),
            size: f.size,
            blake3: f.blake3.clone(),
            version: f.version,
            author: f.author.clone(),
            sig: f.sig.clone(),
        })
    }

    /// First step of receiving: check everything about the offered version before any data flows,
    /// and say where to start (0, or further in when resuming an interrupted transfer).
    pub fn receive_begin(&mut self, sender: &str, inc: &Incoming) -> Result<Begin> {
        match self.receive_check(sender, inc)? {
            Check::Skip => Ok(Begin::Skip),
            Check::Fresh => self.receive_fresh(inc),
            Check::Resume(done) => {
                let plan = self.rekey_plan(inc, done)?;
                match plan.run() {
                    Ok(()) => self.rekey_commit(inc, plan),
                    Err(_) => self.receive_fresh(inc),
                }
            }
        }
    }

    /// The checks of `receive_begin`, without the slow part: says whether to skip, start fresh,
    /// or resume after `done` chunks. The network code runs the re-encryption for a resume
    /// (`rekey_plan` → `RekeyPlan::run` → `rekey_commit`) without holding the vault.
    pub fn receive_check(&mut self, sender: &str, inc: &Incoming) -> Result<Check> {
        ensure!(inc.file.len() == 32 && inc.file.chars().all(|c| c.is_ascii_hexdigit()), "invalid file id");
        let d = self.state.dirs.get(&inc.dir).ok_or_else(|| anyhow!("unknown directory"))?.clone();
        ensure!(d.kind == DirKind::Shared, "invalid directory");
        valid_name(&inc.name)?;
        ensure!(valid_folder(&inc.folder)? == inc.folder, "invalid folder");
        ensure!(d.members.contains_key(&self.me()), "this device is not a member");
        ensure!(sender == inc.author || sender == d.owner, "only the author or the directory owner may deliver a file");
        // The author must be an editor here. The owner may still pass on files written by someone
        // it has since removed or made a viewer: they were accepted while that person could edit,
        // and the author's signature is still checked below.
        let author_ok = d.members.get(&inc.author).is_some_and(|r| r.can_write());
        let former_ok = sender == d.owner && d.former.contains(&inc.author);
        ensure!(author_ok || former_ok, "the author doesn't have edit access to that directory");
        ensure!(inc.size <= self.state.settings.max_file_bytes, "file is larger than the allowed limit");
        ensure!(inc.version >= 1 && inc.blake3.len() == 64, "invalid file version");
        let author: PublicKey = inc.author.parse().map_err(|_| anyhow!("invalid author"))?;
        let sig: [u8; 64] = hex::decode(&inc.sig).ok().and_then(|b| b.try_into().ok()).ok_or_else(|| anyhow!("missing signature"))?;
        let digest = file_digest(&inc.dir, &inc.file, &inc.folder, &inc.name, inc.size, &inc.blake3, inc.version, &inc.author);
        author.verify(&digest, &iroh::Signature::from_bytes(&sig)).map_err(|_| anyhow!("the author's signature doesn't match: the file may have been altered"))?;
        if let Some(e) = self.state.files.get(&inc.file) {
            ensure!(e.dir == inc.dir, "file belongs to a different directory");
            // Keep the highest version. If two devices edited the same version at once, the
            // larger content hash wins on every device, so everyone ends up with the same text.
            let newer = inc.version > e.version || (inc.version == e.version && inc.blake3.as_str() > e.blake3.as_str());
            if !newer {
                return Ok(Check::Skip);
            }
        }
        // Deleted here (or by a member) already: an older or equal version doesn't come back.
        if self.state.deleted.get(&inc.file).is_some_and(|t| t.dir == inc.dir && inc.version <= t.version) {
            return Ok(Check::Skip);
        }
        // Resume a matching unfinished transfer. The chunks already received are checked and
        // re-encrypted under a new key first, so this attempt never reuses a nonce of the last one.
        if let Some(p) = self.state.partials.get(&inc.file)
            && p.version == inc.version && p.blake3 == inc.blake3 && p.size == inc.size
                && let Ok(md) = fs::metadata(self.recv_path(&inc.file)) {
                    let done = (md.len().saturating_sub(crypto::PREFIX as u64) / crypto::SEALED_CHUNK).min(crypto::chunk_count(inc.size) - 1);
                    if done > 0 {
                        return Ok(Check::Resume(done));
                    }
                }
        Ok(Check::Fresh)
    }

    /// Start receiving from the beginning, under a new key.
    pub fn receive_fresh(&mut self, inc: &Incoming) -> Result<Begin> {
        let _ = fs::remove_file(self.recv_path(&inc.file));
        let key = crypto::random_key();
        self.state.partials.insert(
            inc.file.clone(),
            Partial { key: hex::encode(key.as_ref()).into(), fmt: crypto::BLOB_V2, version: inc.version, blake3: inc.blake3.clone(), size: inc.size, started: now() },
        );
        self.save()?;
        Ok(Begin::From(0))
    }

    /// Everything needed to move the verified first `done` chunks of an unfinished transfer to a
    /// new key and prefix, without holding the vault.
    pub fn rekey_plan(&self, inc: &Incoming, done: u64) -> Result<RekeyPlan> {
        let p = self.state.partials.get(&inc.file).ok_or_else(|| anyhow!("transfer was not started"))?;
        let recv = self.recv_path(&inc.file);
        Ok(RekeyPlan {
            old: p.key.bytes::<KEY_LEN>()?,
            new: crypto::random_key(),
            aad: crypto::blob_aad(p.fmt, &inc.file, inc.size)?,
            tmp: recv.with_extension(format!("rekey-{}", hex::encode(crypto::random_bytes::<4>()))),
            recv,
            done,
            size: inc.size,
            version: inc.version,
        })
    }

    /// Put a finished re-encryption in place and remember its key. A crash at any point leaves a
    /// key and file that don't match, which the next attempt detects and answers by starting
    /// over, never by reusing a nonce.
    pub fn rekey_commit(&mut self, inc: &Incoming, plan: RekeyPlan) -> Result<Begin> {
        let still = self.state.partials.get(&inc.file).is_some_and(|p| p.version == plan.version && p.size == plan.size);
        if !still {
            let _ = fs::remove_file(&plan.tmp);
            return self.receive_fresh(inc);
        }
        if let Err(e) = fs::rename(&plan.tmp, &plan.recv) {
            let _ = fs::remove_file(&plan.tmp);
            let _ = e;
            return self.receive_fresh(inc);
        }
        if let Some(e) = self.state.partials.get_mut(&inc.file) {
            e.key = hex::encode(plan.new.as_ref()).into();
        }
        self.save()?;
        Ok(Begin::From(plan.done * crypto::CHUNK as u64))
    }

    /// Second step, part 1: everything needed to write the incoming data, without holding the vault.
    pub fn receive_prepare(&self, inc: &Incoming, offset: u64) -> Result<Receiving> {
        let p = self.state.partials.get(&inc.file).cloned().ok_or_else(|| anyhow!("transfer was not started"))?;
        ensure!(p.version == inc.version && p.blake3 == inc.blake3 && p.size == inc.size, "transfer details changed");
        ensure!(offset.is_multiple_of(crypto::CHUNK as u64) && offset <= inc.size, "invalid resume point");
        let key = p.key.bytes::<KEY_LEN>()?;
        Ok(Receiving { inc: inc.clone(), offset, key, fmt: p.fmt, path: self.recv_path(&inc.file), hash: None })
    }

    /// Second step, part 3: check the hash and put the file in place.
    pub fn receive_complete(&mut self, sender: &str, r: Receiving) -> Result<bool> {
        let inc = &r.inc;
        let offset = r.offset;
        let hash = r.hash.clone().ok_or_else(|| anyhow!("transfer did not finish"))?;
        if !crypto::ct_eq(hash.as_bytes(), inc.blake3.as_bytes()) {
            let _ = fs::remove_file(&r.path);
            self.state.partials.remove(&inc.file);
            self.save()?;
            bail!("file failed integrity check");
        }
        ensure!(self.state.dirs.contains_key(&inc.dir), "directory no longer exists");
        fs::rename(&r.path, self.blob_path(&inc.file))?;
        self.state.partials.remove(&inc.file);
        let key_hex: KeyHex = hex::encode(r.key.as_ref()).into();
        let shown = join_folder(&inc.folder, &inc.name);
        let dname = self.state.dirs[&inc.dir].name.clone();
        let via = if sender != inc.author { format!(" (relayed by {})", self.device_label(sender)) } else { String::new() };
        let via = if offset > 0 { format!("{via}, resumed after {} MB", offset / (1024 * 1024)) } else { via };
        let author_label = self.device_label(&inc.author);
        if let Some(e) = self.state.files.get(&inc.file).cloned() {
            let m = self.state.files.get_mut(&inc.file).unwrap();
            m.name = inc.name.clone();
            m.folder = inc.folder.clone();
            m.size = inc.size;
            m.blake3 = inc.blake3.clone();
            m.key = key_hex;
            m.fmt = r.fmt;
            m.version = inc.version;
            m.edited_by = Some(inc.author.clone());
            m.edited_at = Some(now());
            m.author = inc.author.clone();
            m.sig = inc.sig.clone();
            m.delivered_to.clear();
            m.delivered_noticed = false;
            self.audit("file_updated", format!("{shown} in {dname} to version {} by {author_label}{via} (was {})", inc.version, e.version))?;
            let who = self.person(&inc.author);
            self.notice("changed", format!("{who} saved version {} of {}", inc.version, inc.name), dname.clone(), Some(inc.file.clone()), Some(inc.dir.clone()));
        } else {
            let days = self.state.settings.temp_days;
            self.state.files.insert(
                inc.file.clone(),
                FileMeta {
                    dir: inc.dir.clone(),
                    name: inc.name.clone(),
                    size: inc.size,
                    blake3: inc.blake3.clone(),
                    key: key_hex,
                    fmt: r.fmt,
                    added_by: inc.author.clone(),
                    added_at: now(),
                    expires_at: Some(now() + days * 86_400),
                    version: inc.version,
                    edited_by: None,
                    edited_at: None,
                    folder: inc.folder.clone(),
                    author: inc.author.clone(),
                    sig: inc.sig.clone(),
                    delivered_to: BTreeSet::new(),
                    delivered_noticed: false,
                    expiry_warned: false,
                },
            );
            self.audit("file_received", format!("{shown} ({} bytes) in {dname} from {author_label}{via}, temporary for {days} days", inc.size))?;
            let who = self.person(&inc.author);
            self.notice("added", format!("{who} added {}", inc.name), dname.clone(), Some(inc.file.clone()), Some(inc.dir.clone()));
        }
        // As owner, pass it on to members who haven't paired with the author.
        if self.state.dirs[&inc.dir].owner == self.me() {
            self.queue_file_to_members(&inc.dir, &inc.file, &[sender, inc.author.as_str()]);
        }
        self.save()?;
        Ok(true)
    }

    /// Second step: read the plaintext from `offset` to the end, encrypting as it arrives.
    /// If the connection drops, the encrypted part is kept so the next attempt resumes.
    pub fn receive_finish<R: Read>(&mut self, sender: &str, inc: &Incoming, offset: u64, reader: R) -> Result<bool> {
        let mut r = self.receive_prepare(inc, offset)?;
        r.run(reader)?;
        self.receive_complete(sender, r)
    }

    /// Receive a whole file in one go (both steps). Returns false if it was already up to date.
    pub fn receive_file<R: Read>(&mut self, sender: &str, inc: &Incoming, mut reader: R) -> Result<bool> {
        match self.receive_begin(sender, inc)? {
            Begin::Skip => Ok(false),
            Begin::From(offset) => {
                std::io::copy(&mut (&mut reader).take(offset), &mut std::io::sink())?;
                self.receive_finish(sender, inc, offset, reader)
            }
        }
    }

    /// Decrypt a stored file into a writer (used for export and for sending).
    pub fn read_file<W: Write>(&self, id: &str, w: W) -> Result<u64> {
        let f = self.state.files.get(id).ok_or_else(|| anyhow!("unknown file"))?;
        let key = f.key.bytes::<KEY_LEN>()?;
        let src = BufReader::new(File::open(self.blob_path(id))?);
        let n = crypto::decrypt_stream(&key, &crypto::blob_aad(f.fmt, id, f.size)?, src, w)?;
        ensure!(n == f.size, "stored file has the wrong size");
        Ok(n)
    }

    /// Decrypt from byte `offset` (a multiple of the chunk size) to the end, for resumed sends.
    pub fn read_file_from<W: Write>(&self, id: &str, offset: u64, w: W) -> Result<u64> {
        self.open_blob(id)?.read_from(offset, w)
    }

    /// What's needed to read a stored file without holding the vault, so a slow network send
    /// doesn't block everything else (the app's screens, other transfers).
    pub fn open_blob(&self, id: &str) -> Result<BlobReader> {
        let f = self.state.files.get(id).ok_or_else(|| anyhow!("unknown file"))?;
        Ok(BlobReader { key: f.key.bytes::<KEY_LEN>()?, aad: crypto::blob_aad(f.fmt, id, f.size)?, size: f.size, path: self.blob_path(id) })
    }

    pub fn export_file(&mut self, id: &str, out: &Path, force: bool) -> Result<()> {
        ensure!(force || !out.exists(), "{} exists (use --force to overwrite)", out.display());
        // A new, unpredictable name next to the target: never overwrites anything else there.
        let parent = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let base = out.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
        let tmp = parent.join(format!(".{base}.{}.movv-tmp", hex::encode(crypto::random_bytes::<6>())));
        let blob = self.open_blob(id)?;
        write_export(&blob, &tmp, out)?;
        self.export_done(id, out)
    }

    /// Record a finished export (audit log and "saved" receipt). With `open_blob` and
    /// `write_export`, the decryption itself can run without holding the vault.
    pub fn export_done(&mut self, id: &str, out: &Path) -> Result<()> {
        let name = self.state.files.get(id).map(|f| f.name.clone()).ok_or_else(|| anyhow!("unknown file"))?;
        self.audit("file_exported", format!("{name} to {}", out.display()))?;
        self.send_receipt(id, ReceiptKind::Saved);
        self.save()
    }

    pub fn keep_file(&mut self, id: &str) -> Result<()> {
        let f = self.state.files.get_mut(id).ok_or_else(|| anyhow!("unknown file"))?;
        f.expires_at = None;
        let name = f.name.clone();
        self.audit("file_kept", name)?;
        self.save()
    }

    fn delete_file_inner(&mut self, id: &str) -> Result<()> {
        // Removing the per-file key from state makes the blob unrecoverable (crypto-shredding).
        self.state.files.remove(id);
        self.state.outbox.retain(|o| !matches!(o, Outgoing::File { file, .. } if file == id));
        let _ = fs::remove_file(self.blob_path(id));
        Ok(())
    }

    pub fn delete_file(&mut self, id: &str) -> Result<()> {
        let f = self.state.files.get(id).ok_or_else(|| anyhow!("unknown file"))?;
        let me = self.me();
        let role = self.role_of(&f.dir, &me);
        ensure!(role.is_some_and(|r| r.can_write()) || f.expires_at.is_some(), "you have view-only access");
        let (name, dir, version) = (f.name.clone(), f.dir.clone(), f.version);
        let everyone = self.deletes_for_everyone(&dir);
        self.delete_file_inner(id)?;
        if everyone {
            self.remember_deleted(id, &dir, version);
            let r = self.make_removal(&dir, vec![(id.to_string(), version)], "");
            let n = self.queue_removal(&dir, r, &[]);
            let dname = self.state.dirs[&dir].name.clone();
            self.audit("file_deleted", format!("{name} from {dname}, for everyone ({n} device(s) to tell)"))?;
        } else {
            self.audit("file_deleted", format!("{name} (this device only)"))?;
        }
        self.save()
    }

    /// Deleting in a shared directory you can edit removes it for every member. Viewers, and
    /// personal directories, delete only on this device.
    fn deletes_for_everyone(&self, dir: &str) -> bool {
        self.state.dirs.get(dir).is_some_and(|d| d.kind == DirKind::Shared) && self.role_of(dir, &self.me()).is_some_and(|r| r.can_write())
    }

    fn remember_deleted(&mut self, id: &str, dir: &str, version: u64) {
        let keep = self.state.deleted.get(id).map(|t| t.version).unwrap_or(0).max(version);
        self.state.deleted.insert(id.to_string(), Tombstone { dir: dir.to_string(), version: keep, at: now() });
    }

    /// A signed record of what this device deleted from a shared directory.
    pub fn make_removal(&self, dir: &str, files: Vec<(String, u64)>, folder: &str) -> Removal {
        let by = self.me();
        let at = now();
        let digest = removal_digest(dir, &files, folder, &by, at);
        let sig = self.secret_key().map(|k| hex::encode(k.sign(&digest).to_bytes())).unwrap_or_default();
        Removal { dir: dir.to_string(), files, folder: folder.to_string(), by, at, sig }
    }

    /// Queue a removal for every paired member except `except`. Returns how many.
    fn queue_removal(&mut self, dir: &str, r: Removal, except: &[&str]) -> usize {
        let me = self.me();
        let peers: Vec<String> = self.state.dirs.get(dir).map(|d| d.members.keys().cloned().collect()).unwrap_or_default();
        let peers: Vec<String> = peers.into_iter().filter(|p| *p != me && *p != r.by && self.is_trusted(p) && !except.contains(&p.as_str())).collect();
        for p in &peers {
            self.queue(Outgoing::Removal { peer: p.clone(), removal: r.clone() });
        }
        peers.len()
    }

    /// Apply a removal from another device: delete those file versions (never newer ones) and the
    /// folder, if the deleter may edit the directory.
    pub fn receive_removal(&mut self, sender: &str, r: Removal) -> Result<()> {
        let by: PublicKey = r.by.parse().map_err(|_| anyhow!("bad removal"))?;
        let sig: [u8; 64] = hex::decode(&r.sig)?.try_into().map_err(|_| anyhow!("bad removal signature"))?;
        by.verify(&removal_digest(&r.dir, &r.files, &r.folder, &r.by, r.at), &iroh::Signature::from_bytes(&sig))
            .map_err(|_| anyhow!("removal signature is not valid"))?;
        ensure!(r.files.len() <= 10_000, "too many files in one removal");
        let Some(d) = self.state.dirs.get(&r.dir).cloned() else { return Ok(()) };
        ensure!(d.kind == DirKind::Shared, "invalid directory");
        ensure!(sender == r.by || sender == d.owner, "removals may only come from the device itself or the directory owner");
        // The deleter must be an editor here; the owner may vouch for one it has since removed.
        ensure!(
            d.members.get(&r.by).is_some_and(|x| x.can_write()) || (sender == d.owner && d.former.contains(&r.by)),
            "the device that deleted this doesn't have edit access"
        );
        let folder = if r.folder.is_empty() { String::new() } else { valid_folder(&r.folder)? };
        let mut n = 0;
        for (id, version) in &r.files {
            let here = self.state.files.get(id).map(|f| (f.dir.clone(), f.version));
            if let Some((fdir, v)) = here {
                if fdir != r.dir {
                    continue;
                }
                if v <= *version {
                    self.delete_file_inner(id)?;
                    self.state.partials.remove(id);
                    n += 1;
                } else {
                    continue; // edited after the delete: the newer version stays
                }
            }
            self.remember_deleted(id, &r.dir, *version);
        }
        if !folder.is_empty() {
            let inside = |f: &str| f == folder || f.starts_with(&format!("{folder}/"));
            if let Some(dd) = self.state.dirs.get_mut(&r.dir) {
                dd.folders.retain(|f| !inside(f));
            }
        }
        let who = self.person(&r.by);
        let what = if folder.is_empty() { format!("{n} file(s)") } else { format!("folder {folder} ({n} file(s))") };
        self.audit("removed_by_member", format!("{who} deleted {what} in {}", d.name))?;
        if n > 0 || !folder.is_empty() {
            self.notice("changed", format!("{who} deleted {what}"), d.name.clone(), None, Some(r.dir.clone()));
        }
        // As owner, pass it on to members who aren't paired with the deleter.
        if d.owner == self.me() {
            self.queue_removal(&r.dir, r.clone(), &[sender]);
        }
        self.save()
    }

    /// Delete temporary files whose time is up. Returns how many were removed.
    pub fn purge_expired(&mut self) -> Result<usize> {
        let t = now();
        let soon: Vec<(String, String, String, u64)> = self
            .state
            .files
            .iter()
            .filter(|(_, f)| !f.expiry_warned && f.expires_at.is_some_and(|e| e > t && e - t <= 2 * 86_400))
            .map(|(k, f)| (k.clone(), f.name.clone(), f.dir.clone(), f.expires_at.unwrap_or(t)))
            .collect();
        for (id, name, dir, e) in &soon {
            self.state.files.get_mut(id).unwrap().expiry_warned = true;
            let days = (e - t).div_ceil(86_400);
            let dname = self.state.dirs.get(dir).map(|d| d.name.clone()).unwrap_or_default();
            self.notice("expiring", format!("{name} will be removed in {days} day{}", if days == 1 { "" } else { "s" }), format!("{dname} · keep it to stop that"), Some(id.clone()), Some(dir.clone()));
        }
        if !soon.is_empty() {
            self.save()?;
        }
        let expired: Vec<(String, String)> = self
            .state
            .files
            .iter()
            .filter(|(_, f)| f.expires_at.is_some_and(|e| e <= t))
            .map(|(k, f)| (k.clone(), f.name.clone()))
            .collect();
        for (id, name) in &expired {
            self.delete_file_inner(id)?;
            self.audit("temporary_file_cleared", name.clone())?;
        }
        if !expired.is_empty() {
            self.save()?;
        }
        // Deletions are remembered for a while, then forgotten.
        let old = self.state.deleted.len();
        self.state.deleted.retain(|_, x| x.at + TOMBSTONE_DAYS * 86_400 > t);
        if self.state.deleted.len() != old {
            self.save()?;
        }
        // Unfinished incoming transfers are kept for resuming, but not forever.
        let stale: Vec<String> =
            self.state.partials.iter().filter(|(_, p)| p.started + self.state.settings.temp_days * 86_400 <= t).map(|(k, _)| k.clone()).collect();
        for id in &stale {
            self.state.partials.remove(id);
        }
        if !stale.is_empty() {
            self.save()?;
        }
        if let Ok(rd) = fs::read_dir(self.home.join("blobs")) {
            for e in rd.flatten() {
                let n = e.file_name().to_string_lossy().to_string();
                let orphan_recv = n.strip_suffix(".recv").is_some_and(|id| !self.state.partials.contains_key(id));
                if n.ends_with(".part") || n.contains(".rekey") || orphan_recv {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        Ok(expired.len())
    }

    // ---------- notifications and receipts ----------

    /// A short name for a device: "You", its name, or a short id.
    pub fn person(&self, id: &str) -> String {
        if id == self.me() {
            return "You".into();
        }
        self.state.devices.get(id).map(|d| d.name.clone()).unwrap_or_else(|| {
            self.state.dirs.values().find_map(|d| d.member_names.get(id).cloned()).unwrap_or_else(|| short(id))
        })
    }

    /// Add a notice if this device wants that kind, and tell the hook. Callers save.
    pub fn notice(&mut self, kind: &str, title: String, detail: String, file: Option<String>, dir: Option<String>) {
        let p = &self.state.settings.notices;
        let wanted = match kind {
            "delivered" => p.delivered,
            "opened" => p.opened && p.send_receipts,
            "saved" => p.saved && p.send_receipts,
            "changed" | "added" => p.changed,
            "expiring" => p.expiring,
            _ => true, // pairing requests and refused devices are always shown
        };
        if !wanted {
            return;
        }
        self.state.notice_seq += 1;
        let n = Notice { id: self.state.notice_seq, at: now(), kind: kind.into(), title, detail, file, dir, read: false };
        if let Some(h) = &self.on_notice {
            h(&n, &self.state.settings.notices);
        }
        self.state.notices.push(n);
        let extra = self.state.notices.len().saturating_sub(MAX_NOTICES);
        self.state.notices.drain(..extra);
    }

    pub fn unread_notices(&self) -> usize {
        self.state.notices.iter().filter(|n| !n.read).count()
    }

    /// Mark notices read (all of them when `ids` is empty).
    pub fn mark_read(&mut self, ids: &[u64]) -> Result<()> {
        for n in self.state.notices.iter_mut() {
            if ids.is_empty() || ids.contains(&n.id) {
                n.read = true;
            }
        }
        self.save()
    }

    pub fn clear_notices(&mut self) -> Result<()> {
        self.state.notices.clear();
        self.save()
    }

    pub fn set_notice_prefs(&mut self, p: NoticePrefs) -> Result<()> {
        if p.send_receipts != self.state.settings.notices.send_receipts {
            self.audit("receipts_setting", if p.send_receipts { "this device sends open and save receipts".into() } else { "this device no longer sends receipts".into() })?;
        }
        self.state.settings.notices = p;
        self.save()
    }

    /// Tell the device that added a file that this device opened it or saved a decrypted copy.
    /// Sent only for shared files someone else wrote, at most once an hour per file and kind.
    pub fn send_receipt(&mut self, id: &str, kind: ReceiptKind) {
        let me = self.me();
        let Some(f) = self.state.files.get(id).cloned() else { return };
        let Some(d) = self.state.dirs.get(&f.dir).cloned() else { return };
        // Receipts go to whoever added the file, even if someone else edited it since.
        let to = f.added_by.clone();
        if !self.state.settings.notices.send_receipts || d.kind != DirKind::Shared || to.is_empty() || to == me {
            return;
        }
        let key = format!("{id}:{}", if kind == ReceiptKind::Opened { "opened" } else { "saved" });
        let t = now();
        if self.state.receipts_sent.get(&key).is_some_and(|last| t < last + 3600) {
            return;
        }
        // Straight to the author if paired; otherwise via the directory's owner, who passes it on.
        let peer = if self.is_trusted(&to) && d.members.contains_key(&to) {
            to.clone()
        } else if d.owner != me && self.is_trusted(&d.owner) {
            d.owner.clone()
        } else {
            return;
        };
        let Ok(secret) = self.secret_key() else { return };
        let sig = hex::encode(secret.sign(&receipt_digest(id, &f.dir, kind, &me, t)).to_bytes());
        let receipt = Receipt { file: id.into(), dir: f.dir.clone(), kind, by: me, at: t, sig };
        self.state.receipts_sent.insert(key, t);
        self.queue(Outgoing::Receipt { peer, receipt });
        let _ = self.save();
    }

    /// A receipt arrived from `sender`. Shown if this device wrote the file, passed on if this device owns the directory.
    pub fn receive_receipt(&mut self, sender: &str, r: Receipt) -> Result<()> {
        let me = self.me();
        let by: PublicKey = r.by.parse().map_err(|_| anyhow!("bad receipt"))?;
        let sig: [u8; 64] = hex::decode(&r.sig)?.try_into().map_err(|_| anyhow!("bad receipt signature"))?;
        by.verify(&receipt_digest(&r.file, &r.dir, r.kind, &r.by, r.at), &iroh::Signature::from_bytes(&sig))
            .map_err(|_| anyhow!("receipt signature is not valid"))?;
        ensure!(r.at <= now() + 600, "receipt is from the future");
        let Some(f) = self.state.files.get(&r.file).cloned() else { return Ok(()) };
        let d = self.state.dirs.get(&r.dir).cloned().ok_or_else(|| anyhow!("unknown directory"))?;
        ensure!(f.dir == r.dir && d.kind == DirKind::Shared, "receipt doesn't match the file");
        ensure!(d.members.contains_key(&r.by), "receipt from a device that isn't a member");
        ensure!(sender == r.by || sender == d.owner, "receipts may only come from the device itself or the directory owner");
        if r.by == me {
            return Ok(());
        }
        if f.added_by == me {
            let who = self.person(&r.by);
            let (kind, title, what) = match r.kind {
                ReceiptKind::Opened => ("opened", format!("{who} opened {}", f.name), "opened"),
                ReceiptKind::Saved => ("saved", format!("{who} saved a decrypted copy of {}", f.name), "saved a decrypted copy of"),
            };
            let detail = if r.kind == ReceiptKind::Saved { format!("{} · the copy is outside their vault", d.name) } else { d.name.clone() };
            self.audit("receipt", format!("{who} {what} {} in {}", join_folder(&f.folder, &f.name), d.name))?;
            self.notice(kind, title, detail, Some(r.file.clone()), Some(r.dir.clone()));
        } else if d.owner == me && f.added_by != sender && self.is_trusted(&f.added_by) && d.members.contains_key(&f.added_by) {
            self.queue(Outgoing::Receipt { peer: f.added_by.clone(), receipt: r });
        }
        self.save()
    }

    /// Record that `peer` now has this version of a file; notice once every member has it.
    pub fn mark_delivered(&mut self, file: &str, peer: &str) {
        let me = self.me();
        let Some(f) = self.state.files.get_mut(file) else { return };
        f.delivered_to.insert(peer.to_string());
        if f.delivered_noticed || f.author != me {
            return;
        }
        let Some(d) = self.state.dirs.get(&f.dir) else { return };
        // Members this device delivers to itself; the owner passes files on to the rest.
        let others: Vec<&String> = d.members.keys().filter(|m| **m != me && self.state.devices.contains_key(*m)).collect();
        if others.is_empty() || !others.iter().all(|m| f.delivered_to.contains(*m)) {
            return;
        }
        f.delivered_noticed = true;
        let (name, dir, dname, n) = (f.name.clone(), f.dir.clone(), d.name.clone(), others.len());
        let all = if n == 1 { "the other device".to_string() } else { format!("all {n} devices") };
        self.notice("delivered", format!("{name} delivered to {all}"), dname, Some(file.to_string()), Some(dir));
    }

    // ---------- audit log ----------

    /// Append a signed, hash-chained, encrypted entry. Callers `save()` afterwards.
    pub fn audit(&mut self, event: &str, details: String) -> Result<()> {
        let entry = AuditEntry {
            seq: self.state.audit_head.seq + 1,
            time: now(),
            event: event.to_string(),
            details,
            prev: self.state.audit_head.hash.clone(),
        };
        let canon = serde_json::to_vec(&entry)?;
        let hash = blake3::hash(&canon).to_hex().to_string();
        let sig = self.secret_key()?.sign(hash.as_bytes());
        let line = serde_json::to_vec(&SignedEntry { entry, hash: hash.clone(), sig: hex::encode(sig.to_bytes()) })?;
        let sealed = crypto::seal(&self.key, AUDIT_AAD, &line)?;
        let mut o = OpenOptions::new();
        o.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(self.home.join("audit.log"))?;
        writeln!(f, "{}", hex::encode(sealed))?;
        f.sync_data()?;
        self.state.audit_head.seq += 1;
        self.state.audit_head.hash = hash;
        // Persist the new head immediately so the chain can never fall out of step.
        self.save()
    }

    /// After a crash between appending a log entry and saving state, the log may be one
    /// entry ahead. Entries are encrypted and signed, so only this vault could have written them.
    fn reconcile_audit(&mut self) -> Result<()> {
        let entries = self.audit_entries()?;
        if let Some(last) = entries.last()
            && last.seq > self.state.audit_head.seq {
                let canon = serde_json::to_vec(last)?;
                self.state.audit_head = AuditHead { seq: last.seq, hash: blake3::hash(&canon).to_hex().to_string() };
                self.save()?;
            }
        Ok(())
    }

    /// Read and verify the whole log: decryption, hash chain, signatures, and no truncation.
    pub fn audit_entries(&self) -> Result<Vec<AuditEntry>> {
        let pubkey: PublicKey = self.secret_key()?.public();
        let f = match File::open(self.home.join("audit.log")) {
            Ok(f) => f,
            Err(_) if self.state.audit_head.seq == 0 => return Ok(vec![]),
            Err(e) => return Err(e.into()),
        };
        let mut out = Vec::new();
        let mut prev = String::new();
        for (i, line) in BufReader::new(f).lines().enumerate() {
            let line = line?;
            let sealed = hex::decode(line.trim()).with_context(|| format!("audit entry {} is corrupt", i + 1))?;
            let pt = crypto::open(&self.key, AUDIT_AAD, &sealed).with_context(|| format!("audit entry {} was tampered with", i + 1))?;
            let se: SignedEntry = serde_json::from_slice(&pt)?;
            let canon = serde_json::to_vec(&se.entry)?;
            ensure!(blake3::hash(&canon).to_hex().as_str() == se.hash, "audit entry {} hash mismatch", i + 1);
            ensure!(se.entry.prev == prev, "audit chain broken at entry {}", i + 1);
            ensure!(se.entry.seq == i as u64 + 1, "audit entry {} out of order", i + 1);
            let sig_bytes: [u8; 64] = hex::decode(&se.sig)?.try_into().map_err(|_| anyhow!("bad signature"))?;
            pubkey
                .verify(se.hash.as_bytes(), &iroh::Signature::from_bytes(&sig_bytes))
                .map_err(|_| anyhow!("audit entry {} has an invalid signature", i + 1))?;
            prev = se.hash.clone();
            out.push(se.entry);
        }
        ensure!(
            out.len() as u64 >= self.state.audit_head.seq,
            "audit log was truncated: expected {} entries, found {}",
            self.state.audit_head.seq,
            out.len()
        );
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PW: &str = "correct horse battery";

    /// A file version signed by `author` (a device secret key), as a peer would send it.
    fn signed(author: &SecretKey, dir: &str, file: &str, folder: &str, name: &str, data: &[u8], version: u64) -> Incoming {
        let a = author.public().to_string();
        let hash = blake3::hash(data).to_hex().to_string();
        let digest = file_digest(dir, file, folder, name, data.len() as u64, &hash, version, &a);
        Incoming {
            file: file.into(),
            dir: dir.into(),
            folder: folder.into(),
            name: name.into(),
            size: data.len() as u64,
            blake3: hash,
            version,
            author: a,
            sig: hex::encode(author.sign(&digest).to_bytes()),
        }
    }

    /// A vault that has joined `owner`'s shared directory with the given members.
    fn joined(path: &Path, owner: &SecretKey, others: &[(&SecretKey, Role)]) -> (Vault, String) {
        let mut v = Vault::init(path, PW, "Me").unwrap();
        let o = owner.public().to_string();
        v.trust(&o, "Owner").unwrap();
        let dir = "ef".repeat(16);
        let mut m = BTreeMap::new();
        m.insert(o.clone(), Role::Owner);
        m.insert(v.me(), Role::Editor);
        for (k, r) in others {
            m.insert(k.public().to_string(), *r);
        }
        v.apply_invite(&o, &dir, "Team", &o, m).unwrap();
        (v, dir)
    }

    #[test]
    fn old_kdf_settings_still_open_and_are_upgraded() {
        let d = tempfile::tempdir().unwrap();
        let v = Vault::init(d.path(), PW, "Me").unwrap();
        let phrase = {
            let mut v = v;
            let p = v.new_recovery_phrase().unwrap();
            let m = v.state.main_dir.clone();
            v.create_text_file(&m, "", "a.txt", "hello").unwrap();
            p
        };
        // Rewrite vault.json with weaker settings than the current default, as an older movv
        // did (64 MiB then; the lowest accepted values here, since tests use a smaller default).
        let mut h = read_header(d.path()).unwrap();
        let dk = {
            let k = crypto::derive_key(PW.as_bytes(), &h.kdf).unwrap();
            crypto::open(&k, HEADER_AAD, &hex::decode(&h.wrapped_key).unwrap()).unwrap()
        };
        let old = KdfParams { salt: hex::encode(crypto::random_bytes::<16>()), m_kib: 19 * 1024, t: 2, p: 1 };
        assert!(old.needs_upgrade());
        let k = crypto::derive_key(PW.as_bytes(), &old).unwrap();
        h.wrapped_key = hex::encode(crypto::seal(&k, HEADER_AAD, &dk).unwrap());
        h.kdf = old.clone();
        let rk = crypto::derive_key(phrase.as_bytes(), &old).unwrap();
        h.recovery.as_mut().unwrap().wrapped_key = hex::encode(crypto::seal(&rk, RECOVERY_AAD, &dk).unwrap());
        h.recovery.as_mut().unwrap().kdf = old.clone();
        write_header(d.path(), &h).unwrap();
        // It still opens, and the password wrap is upgraded; no backup with the old wrap is left.
        let v = Vault::unlock(d.path(), PW).unwrap();
        let h2 = read_header(d.path()).unwrap();
        assert!(!h2.kdf.needs_upgrade());
        assert!(!d.path().join("vault.json.bak").exists());
        assert!(v.audit_entries().unwrap().iter().any(|e| e.event == "kdf_upgraded"));
        drop(v);
        assert!(Vault::unlock(d.path(), "wrong password here").is_err());
        drop(Vault::unlock(d.path(), PW).unwrap());
        // The old-settings recovery wrap still works and is upgraded when used.
        assert!(h2.recovery.as_ref().unwrap().kdf.needs_upgrade());
        let v = Vault::recover(d.path(), &phrase, "another good password").unwrap();
        let mut out = Vec::new();
        let id = v.state.files.keys().next().unwrap().clone();
        v.read_file(&id, &mut out).unwrap();
        assert_eq!(out, b"hello");
        assert!(!read_header(d.path()).unwrap().recovery.unwrap().kdf.needs_upgrade());
    }

    /// A vault with one stored file of a few chunks; returns (vault, id, plaintext).
    fn vault_with_blob(path: &Path) -> (Vault, String, Vec<u8>) {
        let mut v = Vault::init(path, PW, "Me").unwrap();
        let data: Vec<u8> = (0..(3 * crypto::CHUNK + 321)).map(|i| (i * 13 % 251) as u8).collect();
        let src = path.join("in.bin");
        fs::write(&src, &data).unwrap();
        let m = v.state.main_dir.clone();
        let id = v.add_file(&m, "", &src).unwrap();
        fs::remove_file(&src).unwrap();
        (v, id, data)
    }

    fn read_err(v: &Vault, id: &str) -> bool {
        v.read_file(id, std::io::sink()).is_err()
    }

    #[test]
    fn stored_files_detect_wrong_key_and_changed_reordered_missing_chunks() {
        let d = tempfile::tempdir().unwrap();
        let (mut v, id, data) = vault_with_blob(d.path());
        assert_eq!(v.state.files[&id].fmt, crypto::BLOB_V2);
        let mut out = Vec::new();
        v.read_file(&id, &mut out).unwrap();
        assert_eq!(out, data);
        let blob = v.blob_path(&id);
        let good = fs::read(&blob).unwrap();
        let c = crypto::SEALED_CHUNK as usize;
        let at = |i: usize| crypto::PREFIX + i * c;
        // Changed byte in a chunk.
        let mut b = good.clone();
        b[at(1) + 7] ^= 1;
        fs::write(&blob, &b).unwrap();
        assert!(read_err(&v, &id));
        // Two chunks swapped.
        let mut b = good.clone();
        let (c0, c1) = (good[at(0)..at(1)].to_vec(), good[at(1)..at(2)].to_vec());
        b[at(0)..at(1)].copy_from_slice(&c1);
        b[at(1)..at(2)].copy_from_slice(&c0);
        fs::write(&blob, &b).unwrap();
        assert!(read_err(&v, &id));
        // A middle chunk removed.
        let mut b = good[..at(1)].to_vec();
        b.extend_from_slice(&good[at(2)..]);
        fs::write(&blob, &b).unwrap();
        assert!(read_err(&v, &id));
        // Last chunk cut off (ends on a chunk boundary).
        fs::write(&blob, &good[..at(3)]).unwrap();
        assert!(read_err(&v, &id));
        // Chunk taken from a different file with the same key is refused (AAD binds the id).
        fs::write(&blob, &good).unwrap();
        let other = "ab".repeat(16);
        fs::copy(&blob, v.blob_path(&other)).unwrap();
        let mut meta = v.state.files[&id].clone();
        meta.name = "other".into();
        v.state.files.insert(other.clone(), meta);
        assert!(read_err(&v, &other));
        // Size or format recorded differently than sealed: refused.
        v.state.files.get_mut(&id).unwrap().size += 1;
        assert!(read_err(&v, &id));
        v.state.files.get_mut(&id).unwrap().size -= 1;
        v.state.files.get_mut(&id).unwrap().fmt = crypto::BLOB_V1;
        assert!(read_err(&v, &id), "a v2 file can't be read as v1");
        v.state.files.get_mut(&id).unwrap().fmt = 9;
        assert!(read_err(&v, &id), "unknown formats are refused");
        v.state.files.get_mut(&id).unwrap().fmt = crypto::BLOB_V2;
        // Wrong key.
        v.state.files.get_mut(&id).unwrap().key = hex::encode([7u8; KEY_LEN]).into();
        assert!(read_err(&v, &id));
    }

    #[test]
    fn old_format_files_still_open() {
        let d = tempfile::tempdir().unwrap();
        let (mut v, id, data) = vault_with_blob(d.path());
        // Re-seal the blob the way movv did before format 2 (AAD = file id only).
        let key = crypto::random_key();
        let mut blob = Vec::new();
        crypto::encrypt_stream(&key, id.as_bytes(), &data[..], &mut blob).unwrap();
        fs::write(v.blob_path(&id), &blob).unwrap();
        // A file record saved by the older version has no "fmt" field.
        let mut j = serde_json::to_value(&v.state.files[&id]).unwrap();
        j.as_object_mut().unwrap().remove("fmt");
        j["key"] = serde_json::Value::String(hex::encode(key.as_ref()));
        let old: FileMeta = serde_json::from_value(j).unwrap();
        assert_eq!(old.fmt, crypto::BLOB_V1);
        v.state.files.insert(id.clone(), old);
        v.save().unwrap();
        drop(v);
        let v = Vault::unlock(d.path(), PW).unwrap();
        let mut out = Vec::new();
        v.read_file(&id, &mut out).unwrap();
        assert_eq!(out, data);
        let mut tail = Vec::new();
        v.read_file_from(&id, crypto::CHUNK as u64, &mut tail).unwrap();
        assert_eq!(tail, &data[crypto::CHUNK..]);
        // Old partial transfers (no "fmt") resume with the old AAD.
        let p: Partial = serde_json::from_str(r#"{"key":"00","version":1,"blake3":"x","size":1,"started":0}"#).unwrap();
        assert_eq!(p.fmt, crypto::BLOB_V1);
    }

    #[test]
    fn file_changed_while_adding_is_refused() {
        let d = tempfile::tempdir().unwrap();
        let mut v = Vault::init(d.path(), PW, "Me").unwrap();
        // add_file seals exactly the size it saw when it opened the file; if the file grows or
        // shrinks while it's read, ChunkWriter's size checks fail the add.
        let key = crypto::random_key();
        let aad = crypto::blob_aad(crypto::BLOB_V2, "x", 10).unwrap();
        let mut w = crypto::ChunkWriter::create(&key, &aad, 10, Vec::new()).unwrap();
        w.write(b"12345").unwrap();
        assert!(w.finish().is_err(), "shrunk");
        let mut w = crypto::ChunkWriter::create(&key, &aad, 10, Vec::new()).unwrap();
        assert!(w.write(&[0u8; crypto::CHUNK + 1]).is_err(), "grew");
        // And a failed add leaves nothing behind.
        let m = v.state.main_dir.clone();
        assert!(v.add_file(&m, "", &d.path().join("missing.bin")).is_err());
        let left: Vec<_> = fs::read_dir(d.path().join("blobs")).unwrap().flatten().collect();
        assert!(left.is_empty());
    }

    #[test]
    fn keys_never_show_in_debug_output_and_export_leaves_neighbours_alone() {
        let d = tempfile::tempdir().unwrap();
        let (mut v, id, data) = vault_with_blob(d.path());
        let f = &v.state.files[&id];
        let shown = format!("{f:?}");
        assert!(!shown.contains(f.key.as_str()) && shown.contains("<redacted>"));
        let p = Partial { key: f.key.clone(), fmt: 2, version: 1, blake3: String::new(), size: 0, started: 0 };
        assert!(!format!("{p:?}").contains(f.key.as_str()));
        // A file named like the old temp name is not touched by an export.
        let out = d.path().join("out.bin");
        let neighbour = d.path().join("out.movv-tmp");
        fs::write(&neighbour, b"keep me").unwrap();
        v.export_file(&id, &out, false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), data);
        assert_eq!(fs::read(&neighbour).unwrap(), b"keep me");
        let stray: Vec<_> = fs::read_dir(d.path()).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".movv-tmp") && e.path() != neighbour).collect();
        assert!(stray.is_empty(), "no temp file left behind");
        assert!(v.export_file(&id, &out, false).is_err(), "won't overwrite without force");
    }

    #[cfg(not(target_os = "macos"))]
    #[test]
    fn touch_id_unlock_is_optional_and_password_always_works() {
        let d = tempfile::tempdir().unwrap();
        let mut v = Vault::init(d.path(), PW, "Me").unwrap();
        assert!(!Vault::has_touch_id(d.path()));
        assert!(v.enable_touch_id("not the password!!").is_err(), "turning it on needs the password");
        v.enable_touch_id(PW).unwrap();
        assert!(Vault::has_touch_id(d.path()));
        drop(v);
        let v = Vault::unlock_touch_id(d.path()).unwrap();
        drop(v);
        drop(Vault::unlock(d.path(), PW).unwrap());
        // macOS drops the item when fingerprints change: clear error, password still works.
        crate::touchid::forget_all();
        assert!(Vault::unlock_touch_id(d.path()).is_err());
        let mut v = Vault::unlock(d.path(), PW).unwrap();
        // Turning it off removes the wrapped key; Touch ID can't open the vault any more.
        v.enable_touch_id(PW).unwrap();
        v.disable_touch_id().unwrap();
        assert!(!Vault::has_touch_id(d.path()));
        drop(v);
        assert!(Vault::unlock_touch_id(d.path()).is_err());
        // Recovery with the phrase turns Touch ID off.
        let mut v = Vault::unlock(d.path(), PW).unwrap();
        let phrase = v.new_recovery_phrase().unwrap();
        v.enable_touch_id(PW).unwrap();
        drop(v);
        drop(Vault::recover(d.path(), &phrase, "a brand new password").unwrap());
        assert!(!Vault::has_touch_id(d.path()));
        // A key from another vault's item doesn't open this one.
        let mut h = read_header(d.path()).unwrap();
        crate::touchid::store("x", &[9u8; 32]).unwrap();
        h.touchid = Some(TouchIdWrap { account: "x".into(), wrapped_key: hex::encode(crypto::seal(&[1u8; 32], TOUCHID_AAD, &[0u8; 32]).unwrap()), created: 0 });
        write_header(d.path(), &h).unwrap();
        assert!(Vault::unlock_touch_id(d.path()).is_err());
    }

    /// BIP39 English test vectors (from the BIP39 reference vectors): the same entropy must give
    /// the same 12 words in every version, and those words must be accepted back.
    #[test]
    fn recovery_words_match_the_bip39_test_vectors() {
        for (entropy, words) in [
            ("00000000000000000000000000000000", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"),
            ("7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f", "legal winner thank year wave sausage worth useful legal winner thank yellow"),
            ("80808080808080808080808080808080", "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"),
            ("ffffffffffffffffffffffffffffffff", "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong"),
        ] {
            let m = bip39::Mnemonic::from_entropy_in(bip39::Language::English, &hex::decode(entropy).unwrap()).unwrap();
            assert_eq!(m.words().collect::<Vec<_>>().join(" "), words);
            assert_eq!(normalize_phrase(&words.to_uppercase()).unwrap().as_str(), words);
        }
        assert!(normalize_phrase("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon").is_err(), "bad checksum");
        assert_eq!(generate_recovery_phrase().unwrap().split(' ').count(), 12);
    }

    #[test]
    fn init_unlock_wrong_password_and_lock() {
        let d = tempfile::tempdir().unwrap();
        let v = Vault::init(d.path(), PW, "Test Mac").unwrap();
        assert!(Vault::unlock(d.path(), PW).is_err(), "second open must fail while locked");
        drop(v);
        assert!(Vault::unlock(d.path(), "wrong password!!").is_err());
        let v = Vault::unlock(d.path(), PW).unwrap();
        assert_eq!(v.state.device_name, "Test Mac");
        assert!(Vault::init(d.path(), PW, "x").is_err());
    }

    #[test]
    fn weak_password_rejected() {
        let d = tempfile::tempdir().unwrap();
        assert!(Vault::init(d.path(), "short", "x").is_err());
    }

    #[test]
    fn files_are_encrypted_at_rest_and_roundtrip() {
        let d = tempfile::tempdir().unwrap();
        let mut v = Vault::init(&d.path().join("v"), PW, "Mac").unwrap();
        let src = d.path().join("secret.txt");
        fs::write(&src, b"TOP-SECRET-CONTENT").unwrap();
        let dir = v.find_dir(PERSONAL_DIR_NAME).unwrap();
        let id = v.add_file(&dir, "", &src).unwrap();
        let blob = fs::read(d.path().join("v/blobs").join(&id)).unwrap();
        assert!(!blob.windows(10).any(|w| w == b"TOP-SECRET"));
        let state = fs::read(d.path().join("v/state.enc")).unwrap();
        assert!(!state.windows(6).any(|w| w == b"secret"));
        let out = d.path().join("out.txt");
        v.export_file(&id, &out, false).unwrap();
        assert_eq!(fs::read(&out).unwrap(), b"TOP-SECRET-CONTENT");
        assert!(v.export_file(&id, &out, false).is_err(), "no silent overwrite");
    }

    #[test]
    fn audit_chain_detects_tampering_and_truncation() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("v");
        let mut v = Vault::init(&home, PW, "Mac").unwrap();
        v.create_dir("Family").unwrap();
        v.create_dir("Work").unwrap();
        assert_eq!(v.audit_entries().unwrap().len(), 3);
        let log = fs::read_to_string(home.join("audit.log")).unwrap();
        let lines: Vec<&str> = log.lines().collect();
        fs::write(home.join("audit.log"), format!("{}\n{}\n", lines[0], lines[1])).unwrap();
        assert!(v.audit_entries().is_err(), "truncation detected");
        fs::write(home.join("audit.log"), format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1])).unwrap();
        assert!(v.audit_entries().is_err(), "reordering detected");
    }

    #[test]
    fn roles_invites_and_names() {
        let d = tempfile::tempdir().unwrap();
        let mut v = Vault::init(d.path(), PW, "Mac").unwrap();
        let me = v.me();
        let peer = SecretKey::generate();
        let p = peer.public().to_string();
        let stranger = SecretKey::generate().public().to_string();
        let dir = v.create_dir("Family").unwrap();
        assert!(v.add_member(&dir, &p, Role::Editor).is_err(), "must pair first");
        v.trust(&p, "Mom").unwrap();
        v.add_member(&dir, &p, Role::Viewer).unwrap();
        assert!(v.state.outbox.iter().any(|o| o.peer() == p));
        // A viewer may not send files in, even correctly signed.
        let inc = signed(&peer, &dir, &"ab".repeat(16), "", "x.txt", b"x", 1);
        assert!(v.receive_file(&p, &inc, &b"x"[..]).is_err());
        // Non-owners can't rewrite membership.
        let mut m = BTreeMap::new();
        m.insert(stranger.clone(), Role::Owner);
        m.insert(me.clone(), Role::Viewer);
        assert!(v.apply_invite(&p, &dir, "Family", &stranger, m).is_err());
        assert!(valid_name("../etc/passwd").is_err());
        assert!(valid_name("a\\b").is_err());
        assert!(valid_folder("Photos/../etc").is_err());
        assert_eq!(valid_folder("/Photos//2026/").ok(), None, "empty segment refused");
        assert_eq!(valid_folder(" Photos/2026 ").unwrap(), "Photos/2026");
    }

    #[test]
    fn received_files_are_temporary_and_expire() {
        let d = tempfile::tempdir().unwrap();
        let owner = SecretKey::generate();
        let (mut v, dir) = joined(d.path(), &owner, &[]);
        let o = owner.public().to_string();
        let fid = "cd".repeat(16);
        let mut bad = signed(&owner, &dir, &fid, "", "note.txt", b"hello family", 1);
        bad.blake3 = "0".repeat(64);
        assert!(v.receive_file(&o, &bad, &b"hello family"[..]).is_err(), "signature no longer matches");
        let inc = signed(&owner, &dir, &fid, "", "note.txt", b"hello family", 1);
        assert!(v.receive_file(&o, &inc, &b"hello family"[..]).unwrap());
        assert!(v.state.files[&fid].expires_at.is_some());
        v.state.files.get_mut(&fid).unwrap().expires_at = Some(0);
        assert_eq!(v.purge_expired().unwrap(), 1);
        assert!(!v.state.files.contains_key(&fid));
    }

    #[test]
    fn signatures_are_required_and_checked() {
        let d = tempfile::tempdir().unwrap();
        let owner = SecretKey::generate();
        let editor = SecretKey::generate();
        let (mut v, dir) = joined(d.path(), &owner, &[(&editor, Role::Editor)]);
        let o = owner.public().to_string();
        let data = b"payroll.csv contents";
        let fid = "aa".repeat(16);
        // The owner relays the editor's file, but changes the name: signature fails.
        let mut altered = signed(&editor, &dir, &fid, "", "payroll.csv", data, 1);
        altered.name = "invoice.csv".into();
        assert!(v.receive_file(&o, &altered, &data[..]).is_err());
        // Signed by someone who isn't a member.
        let outsider = SecretKey::generate();
        assert!(v.receive_file(&o, &signed(&outsider, &dir, &fid, "", "x", data, 1), &data[..]).is_err());
        // The owner can't claim the editor wrote something the editor didn't sign.
        let mut forged = signed(&owner, &dir, &fid, "", "x", data, 1);
        forged.author = editor.public().to_string();
        assert!(v.receive_file(&o, &forged, &data[..]).is_err());
        // A member who is neither author nor owner can't relay.
        let e = editor.public().to_string();
        v.trust(&e, "Editor").unwrap();
        let other = SecretKey::generate();
        v.state.dirs.get_mut(&dir).unwrap().members.insert(other.public().to_string(), Role::Editor);
        let by_other = signed(&other, &dir, &fid, "", "x", data, 1);
        assert!(v.receive_file(&e, &by_other, &data[..]).is_err());
        // Genuine relay of the editor's file by the owner works, and keeps the editor as author.
        let ok = signed(&editor, &dir, &fid, "Reports", "payroll.csv", data, 1);
        assert!(v.receive_file(&o, &ok, &data[..]).unwrap());
        assert_eq!(v.state.files[&fid].author, e);
        assert_eq!(v.state.files[&fid].folder, "Reports");
    }

    /// Deliver everything `from` has queued for `to`, the way the network code does.
    fn pump(from: &mut Vault, to: &mut Vault) {
        let peer = to.me();
        let sender = from.me();
        let items: Vec<Outgoing> = from.state.outbox.iter().filter(|o| o.peer() == peer).cloned().collect();
        for item in items {
            match &item {
                Outgoing::Invite { dir, .. } => {
                    let d = from.state.dirs[dir].clone();
                    to.apply_invite_named(&sender, dir, &d.name, &d.owner, d.members.clone(), from.member_names(dir), d.folders.clone(), d.former.clone()).unwrap();
                }
                Outgoing::File { file, .. } => {
                    let inc = from.outgoing(file, &peer).unwrap();
                    let mut data = Vec::new();
                    from.read_file(file, &mut data).unwrap();
                    to.receive_file(&sender, &inc, &data[..]).unwrap();
                }
                Outgoing::Leave { dir, .. } => {
                    to.receive_leave(&sender, dir).unwrap();
                    from.state.left_dirs.remove(dir);
                }
                Outgoing::Removal { removal, .. } => to.receive_removal(&sender, removal.clone()).unwrap(),
                _ => {}
            }
            from.state.outbox.retain(|o| o != &item);
        }
    }

    /// Every path a member sees in a directory: folders (with a trailing /) and files.
    fn tree(v: &Vault, dir: &str) -> Vec<String> {
        let mut out: Vec<String> = v.folders(dir).into_iter().map(|f| format!("{f}/")).collect();
        out.extend(v.state.files.values().filter(|f| f.dir == dir).map(|f| join_folder(&f.folder, &f.name)));
        out.sort();
        out
    }

    /// An owner and `n` members, all paired with the owner, sharing one directory as editors.
    fn group(n: usize) -> (Vec<tempfile::TempDir>, Vault, Vec<Vault>, String) {
        let dirs: Vec<_> = (0..=n).map(|_| tempfile::tempdir().unwrap()).collect();
        let mut owner = Vault::init(dirs[0].path(), PW, "Owner").unwrap();
        let mut members: Vec<Vault> = (1..=n).map(|i| Vault::init(dirs[i].path(), PW, &format!("M{i}")).unwrap()).collect();
        let dir = owner.create_dir("Team").unwrap();
        for m in members.iter_mut() {
            owner.trust(&m.me(), "M").unwrap();
            m.trust(&owner.me(), "Owner").unwrap();
            owner.add_member(&dir, &m.me(), Role::Editor).unwrap();
        }
        for m in members.iter_mut() {
            pump(&mut owner, m);
        }
        (dirs, owner, members, dir)
    }

    #[test]
    fn files_by_a_removed_author_still_reach_new_members() {
        let (_d, mut owner, mut ms, dir) = group(2);
        let (a, c) = (ms[0].me(), ms[1].me());
        // C hasn't joined yet in this story: take C out first.
        owner.remove_member(&dir, &c).unwrap();
        pump(&mut owner, &mut ms[1]);
        // A adds a file; the owner gets it.
        ms[0].create_text_file(&dir, "", "notes.txt", "from A").unwrap();
        let (left, right) = ms.split_at_mut(1);
        let _ = right;
        pump(&mut left[0], &mut owner);
        assert_eq!(owner.state.files.values().filter(|f| f.dir == dir).count(), 1);
        // A is removed; later C (re)joins. C must still get A's file through the owner.
        owner.remove_member(&dir, &a).unwrap();
        owner.add_member(&dir, &c, Role::Editor).unwrap();
        pump(&mut owner, &mut ms[1]);
        assert_eq!(tree(&ms[1], &dir), vec!["notes.txt"]);
    }

    #[test]
    fn pairing_again_resends_what_the_device_missed() {
        let (_d, mut owner, mut ms, dir) = group(1);
        let m = ms[0].me();
        owner.untrust(&m).unwrap();
        owner.create_text_file(&dir, "Docs", "missed.txt", "while unpaired").unwrap();
        assert!(!owner.state.outbox.iter().any(|o| o.peer() == m), "nothing queued for an untrusted device");
        owner.trust(&m, "M").unwrap();
        pump(&mut owner, &mut ms[0]);
        assert_eq!(tree(&ms[0], &dir), vec!["Docs/", "Docs/missed.txt"]);
    }

    #[test]
    fn deletes_sync_to_every_member_and_dont_come_back() {
        let (_d, mut owner, mut ms, dir) = group(2);
        let f = owner.create_text_file(&dir, "", "old.txt", "v1").unwrap();
        owner.create_text_file(&dir, "a/b", "deep.txt", "x").unwrap();
        owner.create_folder(&dir, "a/empty").unwrap();
        owner.create_text_file(&dir, "", "keep.txt", "k").unwrap();
        for m in ms.iter_mut() {
            pump(&mut owner, m);
        }
        let stale = owner.outgoing(&f, &ms[0].me()).unwrap();
        let mut stale_data = Vec::new();
        owner.read_file(&f, &mut stale_data).unwrap();

        // The owner deletes a file: every member loses it.
        owner.delete_file(&f).unwrap();
        for m in ms.iter_mut() {
            pump(&mut owner, m);
        }
        for m in &ms {
            assert!(!m.state.files.contains_key(&f), "deleted on members too");
        }
        // A late, older copy (say, a slow relay) doesn't bring it back.
        assert!(!ms[0].receive_file(&owner.me(), &stale, &stale_data[..]).unwrap());
        assert!(!ms[0].state.files.contains_key(&f));

        // A member (editor) deletes a folder: the owner and the other member lose it too.
        ms[0].delete_folder(&dir, "a").unwrap();
        let (m0, m1) = ms.split_at_mut(1);
        pump(&mut m0[0], &mut owner);
        pump(&mut owner, &mut m1[0]);
        assert_eq!(tree(&owner, &dir), vec!["keep.txt"]);
        assert_eq!(tree(&m1[0], &dir), vec!["keep.txt"]);
        assert_eq!(tree(&m0[0], &dir), vec!["keep.txt"]);
    }

    #[test]
    fn viewers_and_temporary_copies_delete_only_locally() {
        let (_d, mut owner, mut ms, dir) = group(1);
        let m = ms[0].me();
        owner.add_member(&dir, &m, Role::Viewer).unwrap();
        let f = owner.create_text_file(&dir, "", "a.txt", "x").unwrap();
        pump(&mut owner, &mut ms[0]);
        ms[0].delete_file(&f).unwrap();
        assert!(!ms[0].state.outbox.iter().any(|o| matches!(o, Outgoing::Removal { .. })), "a viewer's delete stays on its device");
        assert!(owner.state.files.contains_key(&f));
        // A forged removal from the viewer is refused by the owner.
        let r = ms[0].make_removal(&dir, vec![(f.clone(), 1)], "");
        assert!(owner.receive_removal(&m, r).is_err());
        assert!(owner.state.files.contains_key(&f));
    }

    #[test]
    fn moving_out_of_a_shared_directory_removes_it_for_everyone() {
        let (_d, mut owner, mut ms, dir) = group(1);
        let f = owner.create_text_file(&dir, "", "plan.txt", "x").unwrap();
        pump(&mut owner, &mut ms[0]);
        assert!(ms[0].state.files.contains_key(&f));
        // The owner moves it into their personal space.
        let main = owner.state.main_dir.clone();
        owner.copy_file(&f, &main, "", true).unwrap();
        pump(&mut owner, &mut ms[0]);
        assert!(!ms[0].state.files.contains_key(&f), "a move out of a shared directory is a delete there, for everyone");
        assert_eq!(tree(&owner, &main), vec!["plan.txt"]);
    }

    #[test]
    fn copying_works_in_steps_and_rechecks_before_committing() {
        let d = tempfile::tempdir().unwrap();
        let mut v = Vault::init(d.path(), PW, "Me").unwrap();
        let main = v.state.main_dir.clone();
        let fam = v.create_dir("Family").unwrap();
        let big: Vec<u8> = (0..(crypto::CHUNK + 777)).map(|i| (i % 233) as u8).collect();
        let src = d.path().join("big.bin");
        fs::write(&src, &big).unwrap();
        v.add_file(&main, "Trip", &src).unwrap();
        v.create_text_file(&main, "Trip", "a.txt", "aaa").unwrap();
        // Plan (locked), run (no vault), commit (locked).
        let plan = v.plan_copy_folder(&main, "Trip", &fam, "", true, false).unwrap();
        let ready = plan.run().unwrap();
        assert_eq!(v.commit_copy(ready).unwrap(), 2);
        let id = v.find_file(&fam, "Trip", "big.bin").unwrap();
        let mut out = Vec::new();
        v.read_file(&id, &mut out).unwrap();
        assert_eq!(out, big);
        // Something with the same name appears while the copy runs: the commit refuses and
        // leaves no temporary files.
        let plan = v.plan_copy_folder(&main, "Trip", &fam, "Later", true, false).unwrap();
        let ready = plan.run().unwrap();
        v.create_text_file(&fam, "Later/Trip", "a.txt", "made meanwhile").unwrap();
        assert!(v.commit_copy(ready).is_err());
        assert_eq!(fs::read_dir(d.path().join("blobs")).unwrap().flatten().filter(|e| e.file_name().to_string_lossy().ends_with(".part")).count(), 0);
        // A source edited while a move runs isn't deleted: the move is refused instead.
        let a = v.find_file(&main, "Trip", "a.txt").unwrap();
        let plan = v.plan_copy_file(&a, &fam, "", true).unwrap();
        let ready = plan.run().unwrap();
        let base = v.state.files[&a].version;
        v.update_text(&a, "edited meanwhile", base).unwrap();
        assert!(v.commit_copy(ready).is_err());
        assert!(v.state.files.contains_key(&a), "the newer edit is kept");
    }

    #[test]
    fn folders_survive_sharing_leaving_and_sharing_again() {
        let (d1, d2) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let mut owner = Vault::init(d1.path(), PW, "Owner").unwrap();
        let mut member = Vault::init(d2.path(), PW, "Member").unwrap();
        let (oi, mi) = (owner.me(), member.me());
        owner.trust(&mi, "Member").unwrap();
        member.trust(&oi, "Owner").unwrap();
        let dir = owner.create_dir("Team").unwrap();
        owner.create_folder(&dir, "directoryA/sub1").unwrap();
        owner.create_text_file(&dir, "directoryA/sub2", "file.xyz.txt", "hello").unwrap();
        let expect = vec!["directoryA/", "directoryA/sub1/", "directoryA/sub2/", "directoryA/sub2/file.xyz.txt"];
        assert_eq!(tree(&owner, &dir), expect);

        owner.add_member(&dir, &mi, Role::Editor).unwrap();
        pump(&mut owner, &mut member);
        assert_eq!(tree(&member, &dir), expect, "first share keeps the structure, empty folders too");

        // The member removes the shared directory (leaves); the owner is told.
        member.delete_dir(&dir).unwrap();
        assert!(!member.state.dirs.contains_key(&dir));
        pump(&mut member, &mut owner);
        assert!(!owner.state.dirs[&dir].members.contains_key(&mi));

        // The owner shares it again: same structure, not flattened.
        owner.add_member(&dir, &mi, Role::Editor).unwrap();
        pump(&mut owner, &mut member);
        assert_eq!(tree(&member, &dir), expect, "sharing again restores the same structure");
        // A folder the owner makes later reaches the member too, even while empty.
        owner.create_folder(&dir, "directoryA/sub3").unwrap();
        pump(&mut owner, &mut member);
        assert!(member.folders(&dir).contains("directoryA/sub3"));
    }

    #[test]
    fn owner_relays_to_members_who_have_not_paired() {
        let d = tempfile::tempdir().unwrap();
        let mut owner = Vault::init(d.path(), PW, "Owner").unwrap();
        let a = SecretKey::generate();
        let b = SecretKey::generate();
        let (ai, bi) = (a.public().to_string(), b.public().to_string());
        owner.trust(&ai, "A").unwrap();
        owner.trust(&bi, "B").unwrap();
        let dir = owner.create_dir("Family").unwrap();
        owner.add_member(&dir, &ai, Role::Editor).unwrap();
        owner.add_member(&dir, &bi, Role::Viewer).unwrap();
        owner.state.outbox.clear();
        let data = b"photo bytes";
        let inc = signed(&a, &dir, &"bb".repeat(16), "Trip", "beach.jpg", data, 1);
        assert!(owner.receive_file(&ai, &inc, &data[..]).unwrap());
        // Queued for B (not back to A).
        assert!(owner.state.outbox.iter().any(|o| *o == Outgoing::File { peer: bi.clone(), file: "bb".repeat(16) }));
        assert!(!owner.state.outbox.iter().any(|o| o.peer() == ai));
        let out = owner.outgoing(&"bb".repeat(16), &bi).unwrap();
        assert_eq!(out.author, ai, "relayed with the original author and signature");
        assert_eq!(out.sig, inc.sig);
    }

    #[test]
    fn interrupted_transfer_resumes() {
        let d = tempfile::tempdir().unwrap();
        let owner = SecretKey::generate();
        let (mut v, dir) = joined(d.path(), &owner, &[]);
        let o = owner.public().to_string();
        let data: Vec<u8> = (0..(3 * crypto::CHUNK + 1234)).map(|i| (i % 251) as u8).collect();
        let fid = "c0".repeat(16);
        let inc = signed(&owner, &dir, &fid, "Videos", "big.mov", &data, 1);
        assert_eq!(v.receive_begin(&o, &inc).unwrap(), Begin::From(0));
        // The connection drops after 2.5 chunks.
        let cut = 2 * crypto::CHUNK + crypto::CHUNK / 2;
        assert!(v.receive_finish(&o, &inc, 0, &data[..cut]).is_err());
        assert!(!v.state.files.contains_key(&fid));
        // Next time it continues after the two complete chunks.
        let from = match v.receive_begin(&o, &inc).unwrap() {
            Begin::From(n) => n,
            Begin::Skip => panic!("should resume"),
        };
        assert_eq!(from, 2 * crypto::CHUNK as u64);
        assert!(v.receive_finish(&o, &inc, from, &data[from as usize..]).unwrap());
        let mut out = Vec::new();
        v.read_file(&fid, &mut out).unwrap();
        assert_eq!(out, data);
        // The sender side can start from the same point.
        let mut tail = Vec::new();
        v.read_file_from(&fid, from, &mut tail).unwrap();
        assert_eq!(tail, &data[from as usize..]);
        assert!(v.state.partials.is_empty());
        // Already up to date now.
        assert_eq!(v.receive_begin(&o, &inc).unwrap(), Begin::Skip);
        // Wrong data from the resume point is caught by the hash.
        let fid2 = "c1".repeat(16);
        let inc2 = signed(&owner, &dir, &fid2, "", "b.bin", &data, 1);
        v.receive_begin(&o, &inc2).unwrap();
        let _ = v.receive_finish(&o, &inc2, 0, &data[..crypto::CHUNK + 5]);
        let mut wrong = data.clone();
        wrong[2 * crypto::CHUNK] ^= 1;
        let from = match v.receive_begin(&o, &inc2).unwrap() { Begin::From(n) => n, _ => 0 };
        assert!(v.receive_finish(&o, &inc2, from, &wrong[from as usize..]).is_err());
        assert!(!v.state.partials.contains_key(&fid2), "bad partial thrown away");
    }

    /// The key and the 19-byte nonce prefix of an unfinished transfer.
    fn partial_key_and_prefix(v: &Vault, fid: &str) -> (String, Vec<u8>) {
        let k = v.state.partials[fid].key.clone();
        let f = fs::read(v.recv_path(fid)).unwrap();
        (k.as_str().to_string(), f[..crypto::PREFIX].to_vec())
    }

    #[test]
    fn every_resume_uses_a_new_key_and_prefix() {
        let d = tempfile::tempdir().unwrap();
        let owner = SecretKey::generate();
        let (mut v, dir) = joined(d.path(), &owner, &[]);
        let o = owner.public().to_string();
        let data: Vec<u8> = (0..(4 * crypto::CHUNK + 77)).map(|i| (i * 7 % 253) as u8).collect();
        let fid = "c2".repeat(16);
        let inc = signed(&owner, &dir, &fid, "", "a.bin", &data, 1);
        assert_eq!(v.receive_begin(&o, &inc).unwrap(), Begin::From(0));
        assert!(v.receive_finish(&o, &inc, 0, &data[..crypto::CHUNK + 10]).is_err());
        let first = partial_key_and_prefix(&v, &fid);
        let mut seen = vec![first];
        // Interrupted twice more; each attempt must run under a key and prefix never used before.
        for cut in [2 * crypto::CHUNK + 3, 3 * crypto::CHUNK + 9] {
            let from = match v.receive_begin(&o, &inc).unwrap() { Begin::From(n) => n, _ => panic!() };
            let now = partial_key_and_prefix(&v, &fid);
            assert!(!seen.iter().any(|s| s.0 == now.0), "key reused on resume");
            assert!(!seen.iter().any(|s| s.1 == now.1), "prefix reused on resume");
            seen.push(now);
            assert!(v.receive_finish(&o, &inc, from, &data[from as usize..cut]).is_err());
        }
        let from = match v.receive_begin(&o, &inc).unwrap() { Begin::From(n) => n, _ => panic!() };
        assert_eq!(from, 3 * crypto::CHUNK as u64);
        assert!(v.receive_finish(&o, &inc, from, &data[from as usize..]).unwrap());
        let mut out = Vec::new();
        v.read_file(&fid, &mut out).unwrap();
        assert_eq!(out, data);
    }

    #[test]
    fn crash_after_last_chunk_then_different_bytes_never_reuses_a_nonce() {
        let d = tempfile::tempdir().unwrap();
        let owner = SecretKey::generate();
        let (mut v, dir) = joined(d.path(), &owner, &[]);
        let o = owner.public().to_string();
        let data: Vec<u8> = (0..(2 * crypto::CHUNK + 500)).map(|i| (i % 249) as u8).collect();
        let fid = "c3".repeat(16);
        let inc = signed(&owner, &dir, &fid, "", "a.bin", &data, 1);
        v.receive_begin(&o, &inc).unwrap();
        // All chunks, the last one included, are written, then the app dies before completing.
        let mut r = v.receive_prepare(&inc, 0).unwrap();
        r.run(&data[..]).unwrap();
        drop(r);
        let before = partial_key_and_prefix(&v, &fid);
        let old_file = fs::read(v.recv_path(&fid)).unwrap();
        // Next attempt starts at the last chunk; a faulty sender sends different bytes there.
        let from = match v.receive_begin(&o, &inc).unwrap() { Begin::From(n) => n, _ => panic!() };
        assert_eq!(from, 2 * crypto::CHUNK as u64);
        let after = partial_key_and_prefix(&v, &fid);
        assert_ne!(before.0, after.0);
        assert_ne!(before.1, after.1);
        let mut bad = data.clone();
        bad[from as usize] ^= 0xff;
        let mut r = v.receive_prepare(&inc, from).unwrap();
        r.run(&bad[from as usize..]).unwrap();
        let path = r.path.clone();
        let new_file = fs::read(&path).unwrap();
        // The re-sealed last chunk is under a different key and prefix than the old one.
        assert_ne!(old_file[..crypto::PREFIX], new_file[..crypto::PREFIX]);
        assert!(v.receive_complete(&o, r).is_err(), "changed bytes fail the signed hash");
        assert!(!v.state.files.contains_key(&fid));
        assert!(!v.state.partials.contains_key(&fid));
        assert!(!path.exists(), "unverified data is thrown away, never shown as a file");
    }

    #[test]
    fn source_changed_during_resume_is_rejected_and_restarts() {
        let d = tempfile::tempdir().unwrap();
        let owner = SecretKey::generate();
        let (mut v, dir) = joined(d.path(), &owner, &[]);
        let o = owner.public().to_string();
        let data: Vec<u8> = (0..(3 * crypto::CHUNK)).map(|i| (i % 241) as u8).collect();
        let fid = "c4".repeat(16);
        let inc = signed(&owner, &dir, &fid, "", "a.bin", &data, 1);
        v.receive_begin(&o, &inc).unwrap();
        assert!(v.receive_finish(&o, &inc, 0, &data[..2 * crypto::CHUNK + 1]).is_err());
        // The author edits the file: a new signed version with new content and hash.
        let mut changed = data.clone();
        changed[10] = 0;
        let inc2 = signed(&owner, &dir, &fid, "", "a.bin", &changed, 2);
        // The old partial doesn't match the new version, so nothing is resumed from it.
        assert_eq!(v.receive_begin(&o, &inc2).unwrap(), Begin::From(0));
        assert!(v.receive_finish(&o, &inc2, 0, &changed[..]).unwrap());
        let mut out = Vec::new();
        v.read_file(&fid, &mut out).unwrap();
        assert_eq!(out, changed);
        // Same version re-sent with different bytes after the resume point: the hash catches it.
        let fid2 = "c5".repeat(16);
        let inc3 = signed(&owner, &dir, &fid2, "", "b.bin", &data, 1);
        v.receive_begin(&o, &inc3).unwrap();
        assert!(v.receive_finish(&o, &inc3, 0, &data[..crypto::CHUNK + 1]).is_err());
        let from = match v.receive_begin(&o, &inc3).unwrap() { Begin::From(n) => n, _ => panic!() };
        let mut tail = data[from as usize..].to_vec();
        tail[100] ^= 1;
        assert!(v.receive_finish(&o, &inc3, from, &tail[..]).is_err());
        assert!(!v.state.files.contains_key(&fid2));
    }

    #[test]
    fn corrupt_partial_starts_over_instead_of_resuming() {
        let d = tempfile::tempdir().unwrap();
        let owner = SecretKey::generate();
        let (mut v, dir) = joined(d.path(), &owner, &[]);
        let o = owner.public().to_string();
        let data: Vec<u8> = (0..(3 * crypto::CHUNK)).map(|i| (i % 239) as u8).collect();
        let fid = "c6".repeat(16);
        let inc = signed(&owner, &dir, &fid, "", "a.bin", &data, 1);
        v.receive_begin(&o, &inc).unwrap();
        assert!(v.receive_finish(&o, &inc, 0, &data[..2 * crypto::CHUNK + 1]).is_err());
        // Flip a byte inside the first stored chunk.
        let p = v.recv_path(&fid);
        let mut f = fs::read(&p).unwrap();
        f[crypto::PREFIX + 5] ^= 1;
        fs::write(&p, f).unwrap();
        assert_eq!(v.receive_begin(&o, &inc).unwrap(), Begin::From(0));
        assert!(v.receive_finish(&o, &inc, 0, &data[..]).unwrap());
    }

    #[test]
    fn folders_and_whole_folder_upload() {
        let d = tempfile::tempdir().unwrap();
        let mut v = Vault::init(&d.path().join("v"), PW, "Mac").unwrap();
        let dir = v.create_dir("Family").unwrap();
        let src = d.path().join("Trip 2026");
        fs::create_dir_all(src.join("Day 1")).unwrap();
        fs::create_dir_all(src.join("Empty")).unwrap();
        fs::write(src.join("plan.md"), b"# plan").unwrap();
        fs::write(src.join("Day 1/beach.jpg"), b"jpg").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink("/etc/passwd", src.join("link")).unwrap();
        assert_eq!(v.add_tree(&dir, "Photos", &src).unwrap(), 2, "symlink skipped");
        let f = v.folders(&dir);
        for want in ["Photos", "Photos/Trip 2026", "Photos/Trip 2026/Day 1", "Photos/Trip 2026/Empty"] {
            assert!(f.contains(want), "{want} missing from {f:?}");
        }
        let id = v.find_path(&dir, "Photos/Trip 2026/Day 1/beach.jpg").unwrap();
        assert_eq!(v.state.files[&id].folder, "Photos/Trip 2026/Day 1");
        // Same name in different folders is fine; same folder isn't.
        let t = v.create_text_file(&dir, "Photos", "plan.md", "x").unwrap();
        assert_ne!(t, v.find_path(&dir, "Photos/Trip 2026/plan.md").unwrap());
        assert!(v.create_text_file(&dir, "Photos", "plan.md", "x").is_err());
        v.create_folder(&dir, "Docs/Tax").unwrap();
        assert!(v.folders(&dir).contains("Docs"));
        assert!(v.create_folder(&dir, "Docs/Tax").is_err());
    }

    #[test]
    fn text_files_edit_and_versioned_updates() {
        let d = tempfile::tempdir().unwrap();
        let mut v = Vault::init(&d.path().join("v"), PW, "Mac").unwrap();
        let peer = SecretKey::generate();
        let p = peer.public().to_string();
        v.trust(&p, "Priya").unwrap();
        let dir = v.create_dir("Engineering").unwrap();
        v.add_member(&dir, &p, Role::Editor).unwrap();

        let id = v.create_text_file(&dir, "", ".env", "API_KEY=secret-123\n").unwrap();
        assert_eq!(&**v.read_text(&id).unwrap(), "API_KEY=secret-123\n");
        let blob = fs::read(d.path().join("v/blobs").join(&id)).unwrap();
        assert!(!blob.windows(10).any(|w| w == b"secret-123"), "no plaintext at rest");
        assert!(v.state.outbox.iter().any(|o| matches!(o, Outgoing::File { file, .. } if *file == id)));
        assert!(v.outgoing(&id, &p).is_some(), "signed and ready to send");

        assert_eq!(v.update_text(&id, "API_KEY=new\n", 1).unwrap(), 2);
        assert!(v.update_text(&id, "API_KEY=stale\n", 1).is_err());

        let old = b"API_KEY=old\n";
        assert!(!v.receive_file(&p, &signed(&peer, &dir, &id, "", ".env", old, 1), &old[..]).unwrap());
        let newer = b"API_KEY=from-priya\n";
        assert!(v.receive_file(&p, &signed(&peer, &dir, &id, "", ".env", newer, 3), &newer[..]).unwrap());
        assert_eq!(&**v.read_text(&id).unwrap(), "API_KEY=from-priya\n");
        assert_eq!(v.state.files[&id].version, 3);
        assert_eq!(v.state.files[&id].expires_at, None, "an update keeps our kept copy kept");

        let (a, b) = (b"A=1\n", b"B=2\n");
        let (ha, hb) = (blake3::hash(a).to_hex().to_string(), blake3::hash(b).to_hex().to_string());
        let (win, lose) = if ha > hb { (a, b) } else { (b, a) };
        assert!(v.receive_file(&p, &signed(&peer, &dir, &id, "", ".env", lose, 4), &lose[..]).unwrap());
        assert!(v.receive_file(&p, &signed(&peer, &dir, &id, "", ".env", win, 4), &win[..]).unwrap());
        assert!(!v.receive_file(&p, &signed(&peer, &dir, &id, "", ".env", lose, 4), &lose[..]).unwrap());
        assert_eq!(v.read_text(&id).unwrap().as_bytes(), win);

        let bin = d.path().join("photo.bin");
        fs::write(&bin, [0xff, 0xfe, 0x00, 0x81]).unwrap();
        let bid = v.add_file(&dir, "", &bin).unwrap();
        assert!(v.read_text(&bid).is_err());
    }

    #[test]
    fn viewers_cannot_edit_text() {
        let d = tempfile::tempdir().unwrap();
        let owner = SecretKey::generate();
        let (mut v, dir) = joined(d.path(), &owner, &[]);
        let me = v.me();
        v.state.dirs.get_mut(&dir).unwrap().members.insert(me, Role::Viewer);
        assert!(v.create_text_file(&dir, "", "notes.md", "# hi").is_err());
        let o = owner.public().to_string();
        let data = b"X=1";
        v.receive_file(&o, &signed(&owner, &dir, &"12".repeat(16), "", ".env", data, 1), &data[..]).unwrap();
        assert!(v.update_text(&"12".repeat(16), "X=2", 1).is_err());
    }

    #[test]
    fn recovery_phrase_resets_password() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("v");
        let mut v = Vault::init(&home, PW, "Mac").unwrap();
        assert!(!Vault::has_recovery(&home));
        let dir = v.find_dir(PERSONAL_DIR_NAME).unwrap();
        let id = v.create_text_file(&dir, "", "keys.env", "API_KEY=s3cret").unwrap();
        let phrase = v.new_recovery_phrase().unwrap();
        assert_eq!(phrase.split(' ').count(), RECOVERY_WORDS);
        assert!(Vault::has_recovery(&home));
        let header = fs::read_to_string(home.join("vault.json")).unwrap();
        for w in phrase.split(' ') {
            assert!(!header.contains(&format!("\"{w}\"")), "phrase is never stored");
        }
        v.change_password("another long password").unwrap();
        assert!(Vault::has_recovery(&home), "changing the password keeps the phrase");
        drop(v);

        let other = new_phrase().unwrap();
        assert!(Vault::recover(&home, &other, "brand new password 1").unwrap_err().to_string().contains("doesn't belong"));
        let mut words: Vec<&str> = phrase.split(' ').collect();
        words.swap(0, 1);
        assert!(Vault::recover(&home, &words.join(" "), "brand new password 1").is_err(), "wrong order fails");
        assert!(Vault::recover(&home, "abandon abandon", "brand new password 1").unwrap_err().to_string().contains("12 words"));
        assert!(Vault::recover(&home, &phrase, "short").is_err(), "new password must be strong");

        // Numbered, upper case, extra spaces: still accepted.
        let typed: String = phrase.split(' ').enumerate().map(|(i, w)| format!(" {}. {}  ", i + 1, w.to_uppercase())).collect();
        let v = Vault::recover(&home, &typed, "brand new password 1").unwrap();
        assert_eq!(&*v.read_text(&id).unwrap(), "API_KEY=s3cret");
        assert!(v.audit_entries().unwrap().iter().any(|e| e.event == "vault_recovered"));
        drop(v);
        assert!(Vault::unlock(&home, PW).is_err() && Vault::unlock(&home, "another long password").is_err());
        let mut v = Vault::unlock(&home, "brand new password 1").unwrap();

        let newer = v.new_recovery_phrase().unwrap();
        drop(v);
        assert!(Vault::recover(&home, &phrase, "brand new password 2").is_err(), "a replaced phrase stops working");
        assert!(Vault::recover(&home, &newer, "brand new password 2").is_ok());
    }

    #[test]
    fn share_from_personal_directories() {
        let d = tempfile::tempdir().unwrap();
        let home = d.path().join("v");
        let mut v = Vault::init(&home, PW, "Mac").unwrap();
        let peer = SecretKey::generate().public().to_string();
        v.trust(&peer, "Nani").unwrap();
        let main = v.find_dir(PERSONAL_DIR_NAME).unwrap();
        assert!(!v.can_share(&main));
        assert!(v.add_member(&main, &peer, Role::Viewer).is_err(), "My vault never leaves this computer");

        // Files in My vault, one inside a folder tree.
        let a = v.create_text_file(&main, "", "wifi.txt", "password: hunter2").unwrap();
        v.create_folder(&main, "Trip/Empty").unwrap();
        let b = v.create_text_file(&main, "Trip", "plan.md", "# Plan").unwrap();
        v.create_text_file(&main, "Trip/Tickets", "flight.json", "{}").unwrap();

        // A new directory is personal until shared.
        let fam = v.create_dir("Family").unwrap();
        assert_eq!(v.state.dirs[&fam].kind, DirKind::Personal);
        assert!(v.can_share(&fam));

        // Copy a file: same content, new id, new key, different ciphertext; original stays.
        let c = v.copy_file(&a, &fam, "", false).unwrap();
        assert_ne!(c, a);
        assert_ne!(v.state.files[&c].key, v.state.files[&a].key);
        assert_eq!(&*v.read_text(&c).unwrap(), "password: hunter2");
        assert!(v.state.files.contains_key(&a));
        assert_ne!(fs::read(home.join("blobs").join(&c)).unwrap(), fs::read(home.join("blobs").join(&a)).unwrap());
        assert!(v.copy_file(&a, &fam, "", false).is_err(), "no silent overwrite");

        // Copy a whole folder, keeping its name and empty subfolders.
        assert_eq!(v.copy_folder(&main, "Trip", &fam, "", true, false).unwrap(), 2);
        assert!(v.find_path(&fam, "Trip/plan.md").is_ok() && v.find_path(&fam, "Trip/Tickets/flight.json").is_ok());
        assert!(v.folders(&fam).contains("Trip/Empty"));
        assert!(v.copy_folder(&main, "Trip", &fam, "", true, false).is_err(), "folder already there");
        assert!(v.copy_folder(&main, "Trip", &main, "Trip/Tickets", true, false).is_err(), "not into itself");

        // Sharing converts the directory and sends everything in it.
        v.add_member(&fam, &peer, Role::Viewer).unwrap();
        assert_eq!(v.state.dirs[&fam].kind, DirKind::Shared);
        let queued = v.state.outbox.iter().filter(|o| matches!(o, Outgoing::File { peer: p, .. } if *p == peer)).count();
        assert_eq!(queued, 3);
        for (id, f) in &v.state.files {
            if f.dir == fam {
                assert!(v.outgoing(id, &peer).is_some(), "copies are signed and sendable");
            }
        }

        // Moving removes the original from My vault; nothing from My vault is ever queued.
        let m = v.copy_file(&b, &fam, "", true).unwrap();
        assert!(!v.state.files.contains_key(&b) && !home.join("blobs").join(&b).exists());
        assert!(v.state.outbox.iter().any(|o| matches!(o, Outgoing::File { file, .. } if *file == m)));
        assert!(v.state.files.iter().filter(|(_, f)| f.dir == main).all(|(id, _)| v.outgoing(id, &peer).is_none()));

        // Move a folder's contents into a new directory.
        let work = v.create_dir("Tickets").unwrap();
        assert_eq!(v.copy_folder(&main, "Trip/Tickets", &work, "", false, true).unwrap(), 1);
        assert!(v.find_path(&work, "flight.json").is_ok());
        assert!(v.find_path(&main, "Trip/Tickets/flight.json").is_err());
        let events: Vec<String> = v.audit_entries().unwrap().into_iter().map(|e| e.event).collect();
        for e in ["file_copied", "folder_copied", "directory_shared", "file_moved", "folder_moved"] {
            assert!(events.iter().any(|x| x == e), "{e} audited");
        }

        // A viewer can't copy into a directory they can only read.
        drop(v);
        let mut v = Vault::unlock(&home, PW).unwrap();
        assert_eq!(v.state.main_dir, main, "main directory remembered");
        let owner = SecretKey::generate();
        let o = owner.public().to_string();
        v.trust(&o, "Ravi").unwrap();
        let ro = "ab".repeat(16);
        let mut mem = BTreeMap::new();
        mem.insert(o.clone(), Role::Owner);
        mem.insert(v.me(), Role::Viewer);
        v.apply_invite(&o, &ro, "Ravi's", &o, mem).unwrap();
        assert!(v.copy_file(&a, &ro, "", false).is_err());
    }


    #[test]
    fn receipts_and_notifications() {
        let d = tempfile::tempdir().unwrap();
        let mut a = Vault::init(&d.path().join("a"), PW, "Ravi").unwrap();
        let mut b = Vault::init(&d.path().join("b"), PW, "Nani").unwrap();
        let (am, bm) = (a.me(), b.me());
        a.trust(&bm, "Nani").unwrap();
        b.trust(&am, "Ravi").unwrap();
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let s2 = seen.clone();
        a.on_notice = Some(Box::new(move |n, _| s2.lock().unwrap().push(n.title.clone())));

        // Ravi shares a file with Nani, who receives it.
        let dir = a.create_dir("Family").unwrap();
        let f = a.create_text_file(&dir, "", "plan.md", "# Plan").unwrap();
        a.add_member(&dir, &bm, Role::Viewer).unwrap();
        let dd = a.state.dirs[&dir].clone();
        b.apply_invite(&am, &dir, &dd.name, &dd.owner, dd.members.clone()).unwrap();
        let inc = a.outgoing(&f, &bm).unwrap();
        b.receive_file(&am, &inc, &b"# Plan"[..]).unwrap();
        assert!(b.state.notices.iter().any(|n| n.kind == "added" && n.title == "Ravi added plan.md"));

        // Delivery to every member is noticed once.
        a.mark_delivered(&f, &bm);
        a.mark_delivered(&f, &bm);
        assert_eq!(a.state.notices.iter().filter(|n| n.kind == "delivered").count(), 1);
        assert_eq!(seen.lock().unwrap().last().unwrap(), "plan.md delivered to the other device");

        // Nani opens it: one signed receipt goes to Ravi, repeats within the hour are skipped.
        b.send_receipt(&f, ReceiptKind::Opened);
        b.send_receipt(&f, ReceiptKind::Opened);
        let receipts: Vec<Receipt> = b.state.outbox.iter().filter_map(|o| match o { Outgoing::Receipt { peer, receipt } if *peer == am => Some(receipt.clone()), _ => None }).collect();
        assert_eq!(receipts.len(), 1);
        let r = receipts[0].clone();
        a.receive_receipt(&bm, r.clone()).unwrap();
        assert!(a.state.notices.iter().any(|n| n.kind == "opened" && n.title == "Nani opened plan.md"));
        assert!(a.audit_entries().unwrap().iter().any(|e| e.event == "receipt"));

        // Forged or misrouted receipts are refused.
        let mut bad = r.clone();
        bad.at += 1;
        assert!(a.receive_receipt(&bm, bad).is_err(), "changed receipt fails its signature");
        let stranger = SecretKey::generate().public().to_string();
        assert!(a.receive_receipt(&stranger, r.clone()).is_err(), "only the reader or the owner may deliver it");

        // Exporting sends a "saved" receipt.
        let out = d.path().join("plan-copy.md");
        b.export_file(&f, &out, false).unwrap();
        let saved = b.state.outbox.iter().find_map(|o| match o { Outgoing::Receipt { receipt, .. } if receipt.kind == ReceiptKind::Saved => Some(receipt.clone()), _ => None }).unwrap();
        a.receive_receipt(&bm, saved).unwrap();
        assert!(a.state.notices.iter().any(|n| n.title == "Nani saved a decrypted copy of plan.md"));

        // Receipts off on the reader: nothing sent. Off on the author: nothing shown.
        b.state.receipts_sent.clear();
        let mut p = b.state.settings.notices.clone();
        p.send_receipts = false;
        b.set_notice_prefs(p).unwrap();
        let before = b.state.outbox.len();
        b.send_receipt(&f, ReceiptKind::Opened);
        assert_eq!(b.state.outbox.len(), before);
        let mut p = a.state.settings.notices.clone();
        p.send_receipts = false;
        a.set_notice_prefs(p).unwrap();
        let n = a.state.notices.len();
        a.receive_receipt(&bm, r).unwrap();
        assert_eq!(a.state.notices.len(), n);

        // Expiring received files are announced once.
        b.state.files.get_mut(&f).unwrap().expires_at = Some(now() + 86_400);
        b.purge_expired().unwrap();
        b.purge_expired().unwrap();
        assert_eq!(b.state.notices.iter().filter(|n| n.kind == "expiring").count(), 1);

        // Read state and persistence.
        assert!(a.unread_notices() > 0);
        a.mark_read(&[]).unwrap();
        assert_eq!(a.unread_notices(), 0);
        let home = d.path().join("a");
        drop(a);
        let a = Vault::unlock(&home, PW).unwrap();
        assert!(a.state.notices.len() >= 3 && !a.state.settings.notices.send_receipts);
    }


    #[test]
    fn delete_and_leave_directories_and_folders() {
        let d = tempfile::tempdir().unwrap();
        let mut a = Vault::init(&d.path().join("a"), PW, "Ravi").unwrap();
        let mut b = Vault::init(&d.path().join("b"), PW, "Nani").unwrap();
        let (am, bm) = (a.me(), b.me());
        a.trust(&bm, "Nani").unwrap();
        b.trust(&am, "Ravi").unwrap();
        let main = a.state.main_dir.clone();
        assert!(a.delete_dir(&main).is_err(), "My vault stays");

        // Personal directory: gone with its files and keys.
        let p = a.create_dir("Scratch").unwrap();
        let pf = a.create_text_file(&p, "", "x.txt", "x").unwrap();
        a.delete_dir(&p).unwrap();
        assert!(!a.state.dirs.contains_key(&p) && !a.state.files.contains_key(&pf));
        assert!(!d.path().join("a/blobs").join(&pf).exists());

        // Folder: its files and empty sub-folders go; the rest stays.
        let fam = a.create_dir("Family").unwrap();
        a.create_folder(&fam, "Trip/Empty").unwrap();
        let t1 = a.create_text_file(&fam, "Trip", "plan.md", "p").unwrap();
        let keep = a.create_text_file(&fam, "", "keep.md", "k").unwrap();
        assert_eq!(a.delete_folder(&fam, "Trip").unwrap(), 1);
        assert!(!a.state.files.contains_key(&t1) && a.state.files.contains_key(&keep));
        assert!(a.folders(&fam).iter().all(|f| !f.starts_with("Trip")));

        // Shared: a member leaves; the owner is told and drops them.
        a.add_member(&fam, &bm, Role::Viewer).unwrap();
        let dd = a.state.dirs[&fam].clone();
        b.apply_invite(&am, &fam, &dd.name, &dd.owner, dd.members.clone()).unwrap();
        b.receive_file(&am, &a.outgoing(&keep, &bm).unwrap(), &b"k"[..]).unwrap();
        b.delete_dir(&fam).unwrap();
        assert!(!b.state.dirs.contains_key(&fam) && !b.state.files.contains_key(&keep));
        assert!(b.state.outbox.iter().any(|o| matches!(o, Outgoing::Leave { peer, dir } if *peer == am && *dir == fam)));
        b.apply_invite(&am, &fam, &dd.name, &dd.owner, dd.members.clone()).unwrap();
        assert!(!b.state.dirs.contains_key(&fam), "no quiet re-joining after leaving");
        a.receive_leave(&bm, &fam).unwrap();
        assert!(!a.state.dirs[&fam].members.contains_key(&bm));
        assert!(a.receive_leave(&bm, &main).is_ok(), "unknown or personal leave is ignored");

        // Shared, owner deletes: every member is told to remove its copy.
        a.add_member(&fam, &bm, Role::Viewer).unwrap();
        b.state.left_dirs.clear();
        let dd = a.state.dirs[&fam].clone();
        b.apply_invite(&am, &fam, &dd.name, &dd.owner, dd.members.clone()).unwrap();
        a.delete_dir(&fam).unwrap();
        assert!(!a.state.dirs.contains_key(&fam) && !a.state.files.contains_key(&keep));
        assert!(a.state.outbox.iter().any(|o| matches!(o, Outgoing::DirGone { peer, .. } if *peer == bm)));
        assert!(!a.state.outbox.iter().any(|o| matches!(o, Outgoing::Invite { dir, .. } | Outgoing::File { peer: dir, .. } if *dir == fam)));
        // What the member receives: a list without them, which removes the directory.
        let mut only = BTreeMap::new();
        only.insert(am.clone(), Role::Owner);
        b.apply_invite(&am, &fam, "Family", &am, only).unwrap();
        assert!(!b.state.dirs.contains_key(&fam));
        let events: Vec<String> = a.audit_entries().unwrap().into_iter().map(|e| e.event).collect();
        for e in ["directory_deleted", "folder_deleted", "member_left"] {
            assert!(events.iter().any(|x| x == e), "{e} audited");
        }
    }

}
