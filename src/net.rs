//! Networking: pairing and file/directory transfer over iroh (QUIC + TLS 1.3).
//!
//! Every connection is end-to-end encrypted and authenticated to the peer's
//! Ed25519 device key by iroh. On top of that:
//!
//! * `movv/pair/1` — pairing with a 6-digit code using SPAKE2 (a PAKE), bound to both
//!   device IDs, with key confirmation in both directions. Pairing is only accepted
//!   while the receiving device has opened a short pairing window, and the window
//!   closes after one success or a few failures, so codes can't be brute-forced.
//! * `movv/xfer/1` — directory updates and files. Connections from devices that are
//!   not on the trusted list are refused before any data is read.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail, ensure};
use hmac::{Hmac, KeyInit, Mac};
use iroh::{
    Endpoint, PublicKey,
    endpoint::{Connection, RecvStream, SendStream, presets},
    protocol::{AcceptError, ProtocolHandler, Router},
};
use iroh_mdns_address_lookup::MdnsAddressLookup;
use rand::{RngExt, rand_core::UnwrapErr, rngs::SysRng};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use sha2::Sha256;
use spake2::{Ed25519Group, Identity, Password, Spake2};
use tokio::time::timeout;
use tokio_util::io::SyncIoBridge;
use zeroize::Zeroizing;

use crate::vault::{Begin, Check, DirKind, Incoming, Outgoing, Receipt, Removal, Role, Vault, short};

pub const ALPN_PAIR: &[u8] = b"movv/pair/1";
pub const ALPN_XFER: &[u8] = b"movv/xfer/2";
const MAX_MSG: usize = 256 * 1024;
const STEP: Duration = Duration::from_secs(30);
const CODE_ENTRY: Duration = Duration::from_secs(180);
pub const PAIR_WINDOW: Duration = Duration::from_secs(300);
const PAIR_MAX_FAILURES: u32 = 5;
const CODE_MAX_TRIES: u32 = 3;

pub type Shared = Arc<Mutex<Vault>>;

/// Things the UI (or CLI) should show as they happen.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Event {
    PairRequest { name: String, device_id: String, code: String, tries: u32, minutes: u64 },
    PairSucceeded { name: String },
    PairFailed { name: String, reason: String },
    PairingClosed { reason: String },
    /// Vault contents changed because of a peer (file received, directory joined, …).
    Changed { what: String },
}

pub type Notify = Arc<dyn Fn(Event) + Send + Sync>;

fn lock(v: &Shared) -> std::sync::MutexGuard<'_, Vault> {
    v.lock().unwrap_or_else(|e| e.into_inner())
}

fn acc(e: anyhow::Error) -> AcceptError {
    AcceptError::from_err(std::io::Error::other(format!("{e:#}")))
}

pub async fn endpoint(v: &Shared) -> Result<Endpoint> {
    let key = lock(v).secret_key()?;
    let ep = Endpoint::builder(presets::N0).secret_key(key).bind().await?;
    let mdns = MdnsAddressLookup::builder().build(ep.id())?;
    ep.address_lookup()?.add(mdns);
    Ok(ep)
}

// ---------- framing ----------

async fn write_msg<T: Serialize>(s: &mut SendStream, m: &T) -> Result<()> {
    let b = serde_json::to_vec(m)?;
    ensure!(b.len() <= MAX_MSG, "message too large");
    timeout(STEP, async {
        s.write_all(&(b.len() as u32).to_be_bytes()).await?;
        s.write_all(&b).await?;
        anyhow::Ok(())
    })
    .await
    .context("timed out")??;
    Ok(())
}

async fn read_msg<T: DeserializeOwned>(r: &mut RecvStream, wait: Duration) -> Result<T> {
    timeout(wait, async {
        let mut len = [0u8; 4];
        r.read_exact(&mut len).await?;
        let n = u32::from_be_bytes(len) as usize;
        ensure!(n <= MAX_MSG, "message too large");
        let mut buf = vec![0u8; n];
        r.read_exact(&mut buf).await?;
        Ok(serde_json::from_slice(&buf)?)
    })
    .await
    .context("timed out waiting for the other device")?
}

// ---------- pairing ----------

#[derive(Serialize, Deserialize)]
enum PairMsg {
    Hello { name: String },
    Challenge { name: String },
    Closed { reason: String },
    Spake { msg: String },
    Confirm { mac: String },
    Done { mac: String },
    Failed { reason: String },
}

fn confirm_mac(key: &[u8], role: &[u8], a: &PublicKey, b: &PublicKey, msg_a: &[u8], msg_b: &[u8]) -> Vec<u8> {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("hmac key");
    m.update(b"movv-pair-confirm-");
    m.update(role);
    m.update(a.as_bytes());
    m.update(b.as_bytes());
    m.update(&(msg_a.len() as u32).to_be_bytes());
    m.update(msg_a);
    m.update(msg_b);
    m.finalize().into_bytes().to_vec()
}

pub fn spake_ids(a: &PublicKey, b: &PublicKey) -> (Identity, Identity) {
    (Identity::new(a.as_bytes()), Identity::new(b.as_bytes()))
}

pub fn new_code() -> Zeroizing<String> {
    // Uniform over 000000-999999, from the operating system's secure random source.
    Zeroizing::new(format!("{:06}", UnwrapErr(SysRng).random_range(0..1_000_000u32)))
}

pub fn format_code(c: &str) -> String {
    format!("{} {}", &c[..3], &c[3..])
}

/// State of the receiving side's pairing window.
#[derive(Debug)]
pub struct PairWindow {
    pub open_until: Option<Instant>,
    /// Failed code checks since the window opened, counted across all connections.
    pub failures: u32,
    /// A pairing session is in progress. Only one runs at a time, so an attacker can't open
    /// many connections and guess codes in parallel.
    pub busy: bool,
}

/// Clears the busy flag when a pairing session ends, however it ends.
struct SessionGuard(Arc<Mutex<PairWindow>>);

impl Drop for SessionGuard {
    fn drop(&mut self) {
        if let Ok(mut w) = self.0.lock() {
            w.busy = false;
        }
    }
}

#[derive(Clone)]
pub struct PairHandler {
    pub vault: Shared,
    pub window: Arc<Mutex<PairWindow>>,
    pub notify: Notify,
}

impl std::fmt::Debug for PairHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PairHandler")
    }
}

impl PairHandler {
    fn window_open(&self) -> bool {
        let w = self.window.lock().unwrap();
        w.open_until.is_some_and(|t| Instant::now() < t) && w.failures < PAIR_MAX_FAILURES
    }

    /// Start a session if the window is open and no other session is running.
    fn try_start(&self) -> Result<SessionGuard, &'static str> {
        let mut w = self.window.lock().unwrap();
        if !(w.open_until.is_some_and(|t| Instant::now() < t) && w.failures < PAIR_MAX_FAILURES) {
            return Err("this device is not accepting pairing requests right now");
        }
        if w.busy {
            return Err("another device is pairing right now; try again in a few minutes");
        }
        w.busy = true;
        Ok(SessionGuard(self.window.clone()))
    }

    fn close_window(&self) {
        self.window.lock().unwrap().open_until = None;
    }

    fn fail(&self) {
        let mut w = self.window.lock().unwrap();
        w.failures += 1;
        if w.failures >= PAIR_MAX_FAILURES {
            w.open_until = None;
            (self.notify)(Event::PairingClosed { reason: format!("closed after {PAIR_MAX_FAILURES} failed attempts") });
        }
    }

    async fn handle(&self, conn: Connection) -> Result<()> {
        let peer = conn.remote_id();
        let me = lock(&self.vault).secret_key()?.public();
        let (mut send, mut recv) = conn.accept_bi().await?;
        let PairMsg::Hello { name } = read_msg(&mut recv, STEP).await? else { bail!("protocol error") };
        let name = crate::vault::valid_name(&name).unwrap_or_else(|_| "Unnamed device".into());

        let _session = match self.try_start() {
            Ok(g) => g,
            Err(reason) => {
                lock(&self.vault).audit("pair_request_refused", format!("{name} ({}): {reason}", short(&peer.to_string())))?;
                write_msg(&mut send, &PairMsg::Closed { reason: reason.into() }).await?;
                send.finish()?;
                conn.closed().await;
                return Ok(());
            }
        };

        let code = new_code();
        {
            let mut v = lock(&self.vault);
            v.notice("pairing", format!("{name} wants to connect"), "Pairing request · the code is on the Trusted devices screen".into(), None, None);
            let _ = v.save();
        }
        (self.notify)(Event::PairRequest {
            name: name.clone(),
            device_id: peer.to_string(),
            code: format_code(&code),
            tries: CODE_MAX_TRIES,
            minutes: CODE_ENTRY.as_secs() / 60,
        });
        {
            let mut v = lock(&self.vault);
            v.audit("pair_request", format!("{name} ({})", short(&peer.to_string())))?;
            v.save()?;
        }
        let my_name = lock(&self.vault).state.device_name.clone();
        write_msg(&mut send, &PairMsg::Challenge { name: my_name }).await?;

        let deadline = Instant::now() + CODE_ENTRY;
        let mut tries = 0;
        let result = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let PairMsg::Spake { msg } = read_msg(&mut recv, left).await? else { bail!("protocol error") };
            let msg_a = hex::decode(msg)?;
            let (ida, idb) = spake_ids(&peer, &me);
            let (state, msg_b) = Spake2::<Ed25519Group>::start_b(&Password::new(code.as_bytes()), &ida, &idb);
            write_msg(&mut send, &PairMsg::Spake { msg: hex::encode(&msg_b) }).await?;
            let PairMsg::Confirm { mac } = read_msg(&mut recv, STEP).await? else { bail!("protocol error") };
            let ok = match state.finish(&msg_a) {
                Ok(k) => {
                    let k = Zeroizing::new(k);
                    let expect = confirm_mac(&k, b"A", &peer, &me, &msg_a, &msg_b);
                    if crate::crypto::ct_eq(&hex::decode(&mac).unwrap_or_default(), &expect) {
                        Some(confirm_mac(&k, b"B", &peer, &me, &msg_a, &msg_b))
                    } else {
                        None
                    }
                }
                Err(_) => None,
            };
            tries += 1;
            match ok {
                Some(mac_b) => break Ok(mac_b),
                None => {
                    self.fail();
                    lock(&self.vault).audit("pair_failed", format!("{name}: wrong code (try {tries})"))?;
                    lock(&self.vault).save()?;
                    if tries >= CODE_MAX_TRIES || !self.window_open() {
                        write_msg(&mut send, &PairMsg::Failed { reason: "wrong code, no tries left".into() }).await?;
                        break Err(anyhow!("too many wrong codes"));
                    }
                    write_msg(&mut send, &PairMsg::Failed { reason: format!("wrong code, {} tries left", CODE_MAX_TRIES - tries) }).await?;
                }
            }
        };
        match result {
            Ok(mac_b) => {
                lock(&self.vault).trust(&peer.to_string(), &name)?;
                write_msg(&mut send, &PairMsg::Done { mac: hex::encode(mac_b) }).await?;
                send.finish()?;
                self.close_window();
                (self.notify)(Event::PairSucceeded { name });
            }
            Err(e) => (self.notify)(Event::PairFailed { name, reason: format!("{e:#}") }),
        }
        conn.closed().await;
        Ok(())
    }
}

impl ProtocolHandler for PairHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        self.handle(connection).await.map_err(acc)
    }
}

/// Requesting side: ask `peer` to pair, then read the code from `get_code`.
/// `codes` delivers what the person types; `need_code(name, error)` is called each time a code is wanted.
pub async fn pair(
    v: &Shared,
    ep: &Endpoint,
    peer: PublicKey,
    mut codes: tokio::sync::mpsc::Receiver<String>,
    need_code: impl Fn(&str, Option<String>),
) -> Result<String> {
    let me = ep.id();
    ensure!(peer != me, "that's this device");
    let conn = timeout(Duration::from_secs(60), ep.connect(peer, ALPN_PAIR)).await.context("couldn't reach that device (is `movv serve --pairing` running there?)")??;
    let (mut send, mut recv) = conn.open_bi().await?;
    let my_name = lock(v).state.device_name.clone();
    write_msg(&mut send, &PairMsg::Hello { name: my_name }).await?;
    let their_name = match read_msg(&mut recv, STEP).await? {
        PairMsg::Challenge { name } => crate::vault::valid_name(&name).unwrap_or_else(|_| "Unnamed device".into()),
        PairMsg::Closed { reason } => bail!("{reason}. Ask them to run `movv serve --pairing`."),
        _ => bail!("protocol error"),
    };
    let mut last_err: Option<String> = None;
    loop {
        need_code(&their_name, last_err.take());
        let typed = timeout(CODE_ENTRY, codes.recv()).await.context("timed out waiting for the code")?.context("pairing cancelled")?;
        let code = Zeroizing::new(typed.replace([' ', '-'], ""));
        if !(code.len() == 6 && code.chars().all(|c| c.is_ascii_digit())) {
            last_err = Some("the code is 6 digits".into());
            continue;
        }
        let (ida, idb) = spake_ids(&me, &peer);
        let (state, msg_a) = Spake2::<Ed25519Group>::start_a(&Password::new(code.as_bytes()), &ida, &idb);
        write_msg(&mut send, &PairMsg::Spake { msg: hex::encode(&msg_a) }).await?;
        let PairMsg::Spake { msg } = read_msg(&mut recv, STEP).await? else { bail!("protocol error") };
        let msg_b = hex::decode(msg)?;
        let k = Zeroizing::new(state.finish(&msg_b).map_err(|_| anyhow!("pairing failed"))?);
        write_msg(&mut send, &PairMsg::Confirm { mac: hex::encode(confirm_mac(&k, b"A", &me, &peer, &msg_a, &msg_b)) }).await?;
        match read_msg(&mut recv, STEP).await? {
            PairMsg::Done { mac } => {
                let expect = confirm_mac(&k, b"B", &me, &peer, &msg_a, &msg_b);
                ensure!(crate::crypto::ct_eq(&hex::decode(mac)?, &expect), "the other device failed verification");
                lock(v).trust(&peer.to_string(), &their_name)?;
                conn.close(0u32.into(), b"paired");
                return Ok(their_name);
            }
            PairMsg::Failed { reason } => {
                last_err = Some(reason.clone());
                if reason.contains("no tries left") {
                    let mut g = lock(v);
                    g.audit("pair_failed", format!("{their_name}: wrong code"))?;
                    g.save()?;
                    bail!("pairing failed");
                }
            }
            _ => bail!("protocol error"),
        }
    }
}

// ---------- transfers ----------

#[derive(Serialize, Deserialize)]
enum Xfer {
    Invite {
        dir: String,
        name: String,
        owner: String,
        members: BTreeMap<String, Role>,
        #[serde(default)]
        names: BTreeMap<String, String>,
        /// The owner's folders, so empty ones appear on members too. Older versions ignore it.
        #[serde(default)]
        folders: BTreeSet<String>,
        /// Former editors, whose earlier files the owner may still pass on.
        #[serde(default)]
        former: BTreeSet<String>,
    },
    /// A signed file version. The receiver answers with a `Reply` before any data is sent.
    File(Incoming),
    /// A signed "opened" / "saved a copy" receipt for the file's author.
    Receipt(Receipt),
    /// A member leaving a shared directory (sent to its owner).
    Leave { dir: String },
    /// Files or a folder deleted from a shared directory, signed by whoever deleted them.
    Removal(Removal),
}

/// The receiver's answer to a file offer.
#[derive(Serialize, Deserialize)]
enum Reply {
    /// Send the plaintext from this byte offset (non-zero when resuming).
    Ready { offset: u64 },
    /// Already have this version or a newer one.
    Skip,
    /// Still receiving an earlier attempt of this file; try again shortly.
    Busy,
    Refused { error: String },
}

#[derive(Serialize, Deserialize)]
struct Ack {
    ok: bool,
    error: Option<String>,
}

#[derive(Clone)]
pub struct XferHandler {
    pub vault: Shared,
    pub notify: Notify,
    /// Files currently being received, so a retry can't disturb a transfer still running.
    pub active: Arc<Mutex<std::collections::HashSet<String>>>,
}

impl std::fmt::Debug for XferHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("XferHandler")
    }
}

impl XferHandler {
    /// Receive one offered file. Ok(None) = answered without data (skip / refused).
    async fn receive(&self, peer: &str, inc: Incoming, send: &mut SendStream, recv: RecvStream) -> Result<Option<bool>> {
        let file = inc.file.clone();
        let out = async {
            let begin = self.begin(peer, &inc).await;
            match begin {
                Err(e) => {
                    self.reject(peer, &e)?;
                    write_msg(send, &Reply::Refused { error: format!("{e:#}") }).await?;
                    send.finish()?;
                    Ok(None)
                }
                Ok(Begin::Skip) => {
                    write_msg(send, &Reply::Skip).await?;
                    send.finish()?;
                    Ok(None)
                }
                Ok(Begin::From(offset)) => {
                    let mut job = lock(&self.vault).receive_prepare(&inc, offset)?;
                    write_msg(send, &Reply::Ready { offset }).await?;
                    // The slow part runs without holding the vault.
                    let job = tokio::task::spawn_blocking(move || job.run(SyncIoBridge::new(recv)).map(|_| job))
                        .await
                        .map_err(|e| anyhow!("{e}"))??;
                    lock(&self.vault).receive_complete(peer, job).map(Some)
                }
            }
        }
        .await;
        self.active.lock().unwrap().remove(&file);
        out
    }

    /// Decide where to start. Re-encrypting an interrupted transfer's received part (for a
    /// resume) can take a while for big files, so it runs without holding the vault.
    async fn begin(&self, peer: &str, inc: &Incoming) -> Result<Begin> {
        let check = lock(&self.vault).receive_check(peer, inc)?;
        match check {
            Check::Skip => Ok(Begin::Skip),
            Check::Fresh => lock(&self.vault).receive_fresh(inc),
            Check::Resume(done) => {
                let plan = lock(&self.vault).rekey_plan(inc, done)?;
                let (ok, plan) = tokio::task::spawn_blocking(move || (plan.run().is_ok(), plan)).await.map_err(|e| anyhow!("{e}"))?;
                if ok { lock(&self.vault).rekey_commit(inc, plan) } else { lock(&self.vault).receive_fresh(inc) }
            }
        }
    }

    fn reject(&self, peer: &str, e: &anyhow::Error) -> Result<()> {
        let mut v = lock(&self.vault);
        let l = v.device_label(peer);
        v.audit("transfer_rejected", format!("from {l}: {e:#}"))?;
        Ok(())
    }

    async fn handle(&self, conn: Connection) -> Result<()> {
        let peer = conn.remote_id().to_string();
        if !lock(&self.vault).is_trusted(&peer) {
            let mut v = lock(&self.vault);
            v.audit("connection_refused", format!("untrusted device {}", short(&peer)))?;
            v.notice("refused", "A device that isn't trusted tried to connect".into(), format!("Device {} was refused", short(&peer)), None, None);
            v.save()?;
            conn.close(1u32.into(), b"not trusted");
            return Ok(());
        }
        loop {
            let (mut send, mut recv) = match conn.accept_bi().await {
                Ok(s) => s,
                Err(_) => return Ok(()), // peer closed
            };
            let msg: Xfer = read_msg(&mut recv, STEP).await?;
            let res: Result<bool> = match msg {
                Xfer::Invite { dir, name, owner, members, names, folders, former } => {
                    lock(&self.vault).apply_invite_named(&peer, &dir, &name, &owner, members, names, folders, former).map(|_| true)
                }
                Xfer::Receipt(r) => lock(&self.vault).receive_receipt(&peer, r).map(|_| true),
                Xfer::Leave { dir } => lock(&self.vault).receive_leave(&peer, &dir).map(|_| true),
                Xfer::Removal(r) => lock(&self.vault).receive_removal(&peer, r).map(|_| true),
                Xfer::File(inc) => {
                    if !self.active.lock().unwrap().insert(inc.file.clone()) {
                        write_msg(&mut send, &Reply::Busy).await?;
                        send.finish()?;
                        continue;
                    }
                    let res = self.receive(&peer, inc, &mut send, recv).await;
                    match res {
                        Err(e) => Err(e),
                        Ok(None) => continue,
                        Ok(Some(done)) => Ok(done),
                    }
                }
            };
            match &res {
                Ok(_) => (self.notify)(Event::Changed { what: "received".into() }),
                Err(e) => self.reject(&peer, e)?,
            }
            // The sender may have gone away mid-transfer; that's fine, the partial is kept.
            let _ = write_msg(&mut send, &Ack { ok: res.is_ok(), error: res.err().map(|e| format!("{e:#}")) }).await;
            let _ = send.finish();
        }
    }
}

impl ProtocolHandler for XferHandler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        self.handle(connection).await.map_err(acc)
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct SyncReport {
    pub device: String,
    pub delivered: usize,
    pub error: Option<String>,
}

/// Deliver queued directory updates and files to every reachable trusted device.
/// Devices being synced right now, so the background loop and "Send now" never work on the
/// same device at the same time.
static SYNCING: std::sync::LazyLock<Mutex<std::collections::HashSet<String>>> = std::sync::LazyLock::new(Default::default);
/// How many times each queued item has failed (not counting "offline"); see `MAX_ITEM_FAILURES`.
static FAILURES: std::sync::LazyLock<Mutex<std::collections::HashMap<String, u32>>> = std::sync::LazyLock::new(Default::default);
/// Wakes the background sender when something new is queued.
static KICK: std::sync::LazyLock<tokio::sync::Notify> = std::sync::LazyLock::new(tokio::sync::Notify::new);
/// An item that fails this many times while its device is reachable is dropped and logged,
/// so it can never hold up everything queued behind it.
const MAX_ITEM_FAILURES: u32 = 5;

/// Ask the background sender to deliver queued items now (called whenever something is queued).
pub fn kick() {
    KICK.notify_one();
}

struct SyncGuard(String);

impl Drop for SyncGuard {
    fn drop(&mut self) {
        if let Ok(mut s) = SYNCING.lock() {
            s.remove(&self.0);
        }
    }
}

/// Deliver queued directory updates and files to every reachable trusted device. Devices are
/// handled at the same time, so an offline one doesn't delay the others.
pub async fn sync(v: &Shared, ep: &Endpoint) -> Result<Vec<SyncReport>> {
    let peers: Vec<String> = {
        let g = lock(v);
        let mut p: Vec<String> = g.state.outbox.iter().map(|o| o.peer().to_string()).collect();
        p.sort();
        p.dedup();
        p
    };
    let mut set = tokio::task::JoinSet::new();
    for peer in peers {
        let (v, ep) = (v.clone(), ep.clone());
        set.spawn(async move {
            let device = lock(&v).device_label(&peer);
            let guard = {
                let mut s = SYNCING.lock().unwrap();
                if !s.insert(peer.clone()) {
                    return SyncReport { device, delivered: 0, error: Some("already sending to this device".into()) };
                }
                SyncGuard(peer.clone())
            };
            let r = sync_peer(&v, &ep, &peer).await;
            drop(guard);
            match r {
                Ok(n) => SyncReport { device, delivered: n, error: None },
                Err(e) => SyncReport { device, delivered: 0, error: Some(format!("{e:#}")) },
            }
        });
    }
    let mut out = Vec::new();
    while let Some(r) = set.join_next().await {
        out.push(r.map_err(|e| anyhow!("{e}"))?);
    }
    Ok(out)
}

enum Sent {
    /// The other device is still receiving an earlier attempt of this file; try next round.
    Busy,
    Delivered,
    Skipped,
    Refused(String),
    Gone,
}

async fn send_item(v: &Shared, conn: &Connection, peer: &str, item: &Outgoing) -> Result<Sent> {
    let (mut send, mut recv) = conn.open_bi().await?;
    match item {
        Outgoing::Invite { dir, .. } => {
            let msg = {
                let g = lock(v);
                g.state.dirs.get(dir).filter(|d| d.kind == DirKind::Shared && d.owner == g.me()).map(|d| Xfer::Invite {
                    dir: dir.clone(),
                    name: d.name.clone(),
                    owner: d.owner.clone(),
                    members: d.members.clone(),
                    names: g.member_names(dir),
                    folders: d.folders.clone(),
                    former: d.former.clone(),
                })
            };
            let Some(m) = msg else { return Ok(Sent::Gone) };
            write_msg(&mut send, &m).await?;
            send.finish()?;
        }
        Outgoing::Receipt { receipt, .. } => {
            write_msg(&mut send, &Xfer::Receipt(receipt.clone())).await?;
            send.finish()?;
        }
        Outgoing::DirGone { dir, name, .. } => {
            // A membership list without the member: every movv version removes its copy.
            let me = lock(v).me();
            let mut members = BTreeMap::new();
            members.insert(me.clone(), Role::Owner);
            write_msg(&mut send, &Xfer::Invite { dir: dir.clone(), name: name.clone(), owner: me, members, names: BTreeMap::new(), folders: BTreeSet::new(), former: BTreeSet::new() }).await?;
            send.finish()?;
        }
        Outgoing::Leave { dir, .. } => {
            write_msg(&mut send, &Xfer::Leave { dir: dir.clone() }).await?;
            send.finish()?;
        }
        Outgoing::Removal { removal, .. } => {
            write_msg(&mut send, &Xfer::Removal(removal.clone())).await?;
            send.finish()?;
        }
        Outgoing::File { file, .. } => {
            let Some(inc) = lock(v).outgoing(file, peer) else { return Ok(Sent::Gone) };
            write_msg(&mut send, &Xfer::File(inc)).await?;
            match read_msg::<Reply>(&mut recv, STEP).await? {
                Reply::Skip => return Ok(Sent::Skipped),
                Reply::Busy => return Ok(Sent::Busy),
                Reply::Refused { error } => return Ok(Sent::Refused(error)),
                Reply::Ready { offset } => {
                    let (vv, fid) = (v.clone(), file.clone());
                    tokio::task::spawn_blocking(move || -> Result<()> {
                        let mut w = SyncIoBridge::new(send);
                        // Hold the vault only long enough to get the file's key, not while sending.
                        let blob = lock(&vv).open_blob(&fid)?;
                        blob.read_from(offset, &mut w)?;
                        let mut send = w.into_inner();
                        send.finish()?;
                        Ok(())
                    })
                    .await
                    .map_err(|e| anyhow!("{e}"))??;
                }
            }
        }
    }
    let ack: Ack = read_msg(&mut recv, Duration::from_secs(600)).await?;
    Ok(if ack.ok { Sent::Delivered } else { Sent::Refused(ack.error.unwrap_or_default()) })
}

async fn sync_peer(v: &Shared, ep: &Endpoint, peer: &str) -> Result<usize> {
    ensure!(lock(v).is_trusted(peer), "not trusted");
    let id: PublicKey = peer.parse()?;
    let conn = timeout(Duration::from_secs(20), ep.connect(id, ALPN_XFER)).await.context("offline")??;
    let mut n = 0;
    // Items to leave for the next round: busy on the other side, or failed this time.
    let mut later: Vec<Outgoing> = Vec::new();
    loop {
        // Files and directory updates first; receipts last.
        let item = {
            let g = lock(v);
            let mine = || g.state.outbox.iter().filter(|o| o.peer() == peer && !later.contains(o));
            mine().find(|o| !matches!(o, Outgoing::Receipt { .. })).or_else(|| mine().next()).cloned()
        };
        let Some(item) = item else { break };
        let key = format!("{peer}:{}", serde_json::to_string(&item).unwrap_or_default());
        // An error here leaves the item queued; the receiver keeps what arrived so far and the
        // next attempt resumes. Only a lost connection stops this round; one bad item doesn't
        // hold up the rest.
        let outcome = match send_item(v, &conn, peer, &item).await {
            Ok(o) => o,
            Err(e) if conn.close_reason().is_some() => return Err(e),
            Err(e) => {
                let fails = {
                    let mut f = FAILURES.lock().unwrap();
                    let c = f.entry(key.clone()).or_insert(0);
                    *c += 1;
                    *c
                };
                // Receipts and leave notices aren't worth retrying (e.g. an older movv there).
                let give_up = fails >= MAX_ITEM_FAILURES || matches!(item, Outgoing::Receipt { .. } | Outgoing::Leave { .. });
                if give_up {
                    FAILURES.lock().unwrap().remove(&key);
                    let mut g = lock(v);
                    g.state.outbox.retain(|o| o != &item);
                    let l = g.device_label(peer);
                    if !matches!(item, Outgoing::Receipt { .. }) {
                        g.audit("delivery_failed", format!("gave up on an item for {l} after {fails} attempt(s): {e:#}"))?;
                    }
                    g.save()?;
                } else {
                    later.push(item);
                }
                continue;
            }
        };
        if matches!(outcome, Sent::Busy) {
            later.push(item);
            continue;
        }
        FAILURES.lock().unwrap().remove(&key);
        let mut g = lock(v);
        g.state.outbox.retain(|o| o != &item);
        let l = g.device_label(peer);
        let what = match &item {
            Outgoing::Invite { dir, .. } => format!("directory update for {}", g.state.dirs.get(dir).map(|d| d.name.clone()).unwrap_or_default()),
            Outgoing::File { file, .. } => g
                .state
                .files
                .get(file)
                .map(|f| format!("{} in {}", crate::vault::join_folder(&f.folder, &f.name), g.state.dirs.get(&f.dir).map(|d| d.name.as_str()).unwrap_or("?")))
                .unwrap_or_default(),
            Outgoing::Receipt { receipt, .. } => format!("receipt for {}", g.state.files.get(&receipt.file).map(|f| f.name.clone()).unwrap_or_default()),
            Outgoing::DirGone { name, .. } => format!("removal of {name}"),
            Outgoing::Leave { .. } => "leave notice".into(),
            Outgoing::Removal { removal, .. } => format!("deletion of {} file(s) in {}", removal.files.len(), g.state.dirs.get(&removal.dir).map(|d| d.name.as_str()).unwrap_or("?")),
        };
        match outcome {
            Sent::Delivered if matches!(item, Outgoing::Receipt { .. }) => g.save()?,
            Sent::Delivered if matches!(item, Outgoing::Leave { .. }) => {
                if let Outgoing::Leave { dir, .. } = &item {
                    g.state.left_dirs.remove(dir);
                }
                g.save()?
            }
            Sent::Delivered => {
                n += 1;
                if let Outgoing::File { file, .. } = &item {
                    g.mark_delivered(file, peer);
                }
                g.audit("delivered", format!("{what} to {l}"))?;
            }
            Sent::Refused(err) => g.audit("delivery_refused", format!("{what} to {l}: {err}"))?,
            Sent::Skipped => {
                if let Outgoing::File { file, .. } = &item {
                    g.mark_delivered(file, peer);
                }
                g.save()?
            }
            Sent::Gone | Sent::Busy => g.save()?,
        }
    }
    conn.close(0u32.into(), b"done");
    Ok(n)
}

/// A running device: accepts transfers from trusted devices, accepts pairing while
/// the pairing window is open, retries deliveries and clears expired files.
pub struct Service {
    pub endpoint: Endpoint,
    router: Router,
    window: Arc<Mutex<PairWindow>>,
    background: tokio::task::JoinHandle<()>,
}

impl Service {
    pub async fn start(v: Shared, notify: Notify) -> Result<Service> {
        let ep = endpoint(&v).await?;
        let window = Arc::new(Mutex::new(PairWindow { open_until: None, failures: 0, busy: false }));
        let router = Router::builder(ep.clone())
            .accept(ALPN_PAIR, PairHandler { vault: v.clone(), window: window.clone(), notify: notify.clone() })
            .accept(ALPN_XFER, XferHandler { vault: v.clone(), notify: notify.clone(), active: Default::default() })
            .spawn();
        let (bv, bep, bn) = (v.clone(), ep.clone(), notify.clone());
        let background = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(60));
            loop {
                // Every minute (retries, expiry), or about a second after something is queued.
                tokio::select! {
                    _ = tick.tick() => {}
                    _ = KICK.notified() => tokio::time::sleep(Duration::from_secs(1)).await,
                }
                let purged = { lock(&bv).purge_expired().unwrap_or(0) };
                let pending = !lock(&bv).state.outbox.is_empty();
                if pending
                    && let Ok(r) = sync(&bv, &bep).await
                        && r.iter().any(|x| x.delivered > 0) {
                            bn(Event::Changed { what: "delivered".into() });
                        }
                if purged > 0 {
                    bn(Event::Changed { what: "expired".into() });
                }
            }
        });
        Ok(Service { endpoint: ep, router, window, background })
    }

    pub fn open_pairing(&self) -> u64 {
        let mut w = self.window.lock().unwrap();
        w.open_until = Some(Instant::now() + PAIR_WINDOW);
        w.failures = 0;
        PAIR_WINDOW.as_secs()
    }

    pub fn close_pairing(&self) {
        self.window.lock().unwrap().open_until = None;
    }

    /// Seconds left in the pairing window, if it's open.
    pub fn pairing_left(&self) -> Option<u64> {
        let w = self.window.lock().unwrap();
        w.open_until.and_then(|t| t.checked_duration_since(Instant::now())).filter(|_| w.failures < PAIR_MAX_FAILURES).map(|d| d.as_secs())
    }

    pub async fn shutdown(self) {
        self.background.abort();
        let _ = self.router.shutdown().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handler() -> (PairHandler, tempfile::TempDir) {
        let d = tempfile::tempdir().unwrap();
        let v = Vault::init(d.path(), "correct horse battery", "Me").unwrap();
        let h = PairHandler {
            vault: Arc::new(Mutex::new(v)),
            window: Arc::new(Mutex::new(PairWindow { open_until: None, failures: 0, busy: false })),
            notify: Arc::new(|_| {}),
        };
        (h, d)
    }

    /// movv's connections use iroh's default TLS settings (`endpoint()` sets no crypto
    /// provider), which with iroh 1.7's default `tls-ring-ml-kem` feature negotiate the hybrid
    /// post-quantum key exchange X25519MLKEM768. This fails if a dependency change ever drops it.
    #[tokio::test]
    async fn connections_negotiate_hybrid_post_quantum_key_exchange() {
        const ALPN: &[u8] = b"movv/test/pq";
        let server = Endpoint::builder(presets::Minimal).alpns(vec![ALPN.to_vec()]).bind().await.unwrap();
        let client = Endpoint::builder(presets::Minimal).bind().await.unwrap();
        let (c, s) = tokio::join!(async { client.connect(server.addr(), ALPN).await.unwrap() }, async {
            server.accept().await.unwrap().await.unwrap()
        });
        let group = |hd: Option<Box<dyn std::any::Any>>| {
            hd.and_then(|d| d.downcast::<noq::crypto::rustls::HandshakeData>().ok())
                .and_then(|d| d.negotiated_key_exchange_group)
                .map(|g| format!("{g:?}"))
        };
        assert_eq!(group(c.handshake_data()).as_deref(), Some("X25519MLKEM768"));
        assert_eq!(group(s.handshake_data()).as_deref(), Some("X25519MLKEM768"));
        client.close().await;
        server.close().await;
    }

    /// Pairing between versions needs identical HMAC output. The value was recorded with movv
    /// 0.1.0 (hmac 0.12, sha2 0.10); RFC 4231 test case 2 checks HMAC-SHA256 itself.
    #[test]
    fn pairing_confirmation_matches_older_versions() {
        let a = iroh::SecretKey::from_bytes(&[1u8; 32]).public();
        let b = iroh::SecretKey::from_bytes(&[2u8; 32]).public();
        let m = confirm_mac(&[7u8; 32], b"requester", &a, &b, b"spake-a", b"spake-b");
        assert_eq!(hex::encode(m), "88e9b8f6f659d7a29a54e32a3bf38d213cc233fbe6fcd451317c2272120d2de1");
        let mut h = <Hmac<Sha256> as KeyInit>::new_from_slice(b"Jefe").unwrap();
        h.update(b"what do ya want for nothing?");
        assert_eq!(hex::encode(h.finalize().into_bytes()), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
    }

    #[test]
    fn pairing_codes_are_six_digits_and_vary() {
        let codes: std::collections::BTreeSet<String> = (0..50).map(|_| new_code().to_string()).collect();
        assert!(codes.iter().all(|c| c.len() == 6 && c.chars().all(|d| d.is_ascii_digit())));
        assert!(codes.len() > 45, "codes come from a random source");
    }

    #[test]
    fn pairing_runs_one_session_at_a_time_and_caps_failures() {
        let (h, _d) = handler();
        assert!(h.try_start().is_err(), "closed window refuses");
        h.window.lock().unwrap().open_until = Some(Instant::now() + PAIR_WINDOW);
        let first = h.try_start().expect("first session starts");
        assert!(h.try_start().is_err(), "a second, parallel session is refused");
        drop(first);
        let again = h.try_start().expect("free again once the first ends");
        // Failures count across sessions; after the cap the window closes for everyone.
        for _ in 0..PAIR_MAX_FAILURES {
            h.fail();
        }
        drop(again);
        assert!(!h.window_open());
        assert!(h.try_start().is_err());
    }
}
