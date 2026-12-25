//! movv — secure peer-to-peer file sharing for family and teams.
//!
//! Security model (details in SECURITY.md):
//! * Everything on disk is encrypted; the key comes from your password (Argon2id).
//! * Devices connect directly (QUIC + TLS 1.3) and are identified by Ed25519 keys.
//! * A new device must be approved once with a 6-digit code (SPAKE2); after that
//!   it is trusted and can reconnect. Untrusted devices are refused.
//! * Shared directories have one owner; members are viewers or editors.
//! * Received files are temporary (7 days) unless you keep them.
//! * Every action goes into a signed, hash-chained, encrypted audit log.


use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use anyhow::{Context, Result, anyhow, bail, ensure};
use clap::{Parser, Subcommand};
use zeroize::Zeroizing;

use movv::net;
use movv::vault::{self, DirKind, Role, Vault, default_home, short};

#[derive(Parser)]
#[command(name = "movv", version, about = "Secure peer-to-peer file sharing")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new encrypted vault on this computer
    Init {
        /// A name other devices will see, e.g. "Ravi's MacBook"
        #[arg(long)]
        name: String,
    },
    /// Show this device's ID
    Id,
    /// Change the vault password
    Password,
    /// Make a new 12-word recovery phrase (the old one stops working)
    RecoveryPhrase,
    /// Forgot the password? Open the vault with the 12-word recovery phrase and set a new password
    Recover,
    /// Stay online: receive files, deliver queued items, clear expired files
    Serve {
        /// Accept pairing requests for the next 5 minutes
        #[arg(long)]
        pairing: bool,
    },
    /// Ask another device to pair (it must be running `movv serve --pairing`)
    Pair { device_id: String },
    /// List trusted devices
    Devices,
    /// Remove a trusted device; it will need a new code to connect again
    Untrust { device: String },
    /// List directories
    Dirs,
    /// Create a directory. It stays personal until you share it
    Mkdir { name: String },
    /// List folders and files in a directory, or in a folder: `movv ls Family Photos/2026`
    Ls { dir: String, folder: Option<String> },
    /// Create a folder inside a directory: `movv mkfolder Family Photos/2026`
    Mkfolder { dir: String, folder: String },
    /// Share a directory with a trusted device
    Share {
        dir: String,
        device: String,
        #[arg(long, default_value = "viewer")]
        role: String,
    },
    /// Stop sharing a directory with a device
    Unshare { dir: String, device: String },
    /// Add a file, or a whole folder, to a directory (encrypted; members get it on next sync)
    Put {
        dir: String,
        path: PathBuf,
        /// Folder inside the directory to put it in, like "Photos/2026"
        #[arg(long, default_value = "")]
        to: String,
    },
    /// Decrypt a file out of the vault
    Get {
        dir: String,
        name: String,
        out: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Print a text file (for example an .env) without writing it to disk
    Cat { dir: String, name: String },
    /// Create or replace a text file from standard input: `movv write Team .env < .env`
    Write { dir: String, name: String },
    /// Copy a file or folder into another directory: `movv copy "My vault" Trip Family`
    Copy {
        dir: String,
        /// File or folder path inside `dir`; "" for everything in it
        path: String,
        to_dir: String,
        /// Folder in the target directory
        #[arg(long, default_value = "")]
        to: String,
        /// Copy only what is inside the folder, not the folder itself
        #[arg(long)]
        contents: bool,
        /// Remove the original after copying
        #[arg(long = "move")]
        remove: bool,
    },
    /// Show notifications (files opened, saved, delivered, changed …) and mark them read
    Notifications {
        #[arg(long, default_value_t = 20)]
        last: usize,
    },
    /// Keep a received file instead of letting it expire
    Keep { dir: String, name: String },
    /// Delete a file (in a shared directory you can edit: for every member)
    Rm { dir: String, name: String },
    /// Delete a directory (the owner deletes it for everyone; a member leaves it)
    Rmdir {
        dir: String,
        #[arg(long)]
        yes: bool,
    },
    /// Delete a folder and everything in it from this device
    Rmfolder { dir: String, folder: String },
    /// Deliver queued files and directory updates now
    Sync,
    /// Show the audit history (verifies signatures and the hash chain)
    Audit {
        #[arg(long, default_value_t = 50)]
        last: usize,
    },
    /// Delete expired temporary files now
    Gc,
}

fn password(prompt: &str) -> Result<Zeroizing<String>> {
    if let Ok(p) = std::env::var("MOVV_PASSWORD") {
        return Ok(Zeroizing::new(p));
    }
    Ok(Zeroizing::new(rpassword::prompt_password(prompt)?))
}

fn open() -> Result<Vault> {
    let home = default_home();
    let pw = password("Vault password: ")?;
    let mut v = Vault::unlock(&home, &pw)?;
    v.purge_expired()?;
    Ok(v)
}

fn print_phrase(phrase: &str) {
    println!("\nRECOVERY PHRASE — write these 12 words down, in order, and keep them somewhere safe:\n");
    for (i, w) in phrase.split(' ').enumerate() {
        print!("{:>4}. {:<10}", i + 1, w);
        if i % 4 == 3 {
            println!();
        }
    }
    println!("\nAnyone with these words can open this vault. They are shown only once.");
    println!("If you forget your password, `movv recover` resets it with these words.\n");
}

fn resolve_device(v: &Vault, s: &str) -> Result<String> {
    if v.is_trusted(s) {
        return Ok(s.to_string());
    }
    let hits: Vec<_> = v.state.devices.iter().filter(|(_, d)| d.name.eq_ignore_ascii_case(s)).map(|(k, _)| k.clone()).collect();
    match hits.len() {
        1 => Ok(hits[0].clone()),
        0 => bail!("'{s}' is not a trusted device (see `movv devices`)"),
        _ => bail!("several devices are named '{s}'; use the device ID"),
    }
}

fn when(t: u64) -> String {
    let d = vault::now().saturating_sub(t);
    match d {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", d / 60),
        3600..86400 => format!("{} h ago", d / 3600),
        _ => format!("{} days ago", d / 86400),
    }
}

fn human(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut x = n as f64;
    let mut i = 0;
    while x >= 1024.0 && i < 4 {
        x /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{n} B") } else { format!("{x:.1} {}", U[i]) }
}

#[tokio::main]
async fn main() {
    movv::harden_process();
    if let Err(e) = run().await {
        eprintln!("error: {e:#}");
        std::process::exit(1);
    }
}

async fn run() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Init { name } => {
            let home = default_home();
            ensure!(!Vault::exists(&home), "a vault already exists at {}", home.display());
            let pw = password("Choose a vault password (12+ characters): ")?;
            if std::env::var("MOVV_PASSWORD").is_err() {
                let again = password("Repeat password: ")?;
                ensure!(*pw == *again, "passwords don't match");
            }
            let mut v = Vault::init(&home, &pw, &name)?;
            let phrase = v.new_recovery_phrase()?;
            println!("Vault created at {}", home.display());
            println!("Device ID: {}", v.me());
            print_phrase(&phrase);
        }
        Cmd::Id => println!("{}", open()?.me()),
        Cmd::Password => {
            let v = open()?;
            let new = Zeroizing::new(rpassword::prompt_password("New password (12+ characters): ")?);
            let again = Zeroizing::new(rpassword::prompt_password("Repeat new password: ")?);
            ensure!(*new == *again, "passwords don't match");
            v.change_password(&new)?;
            println!("Password changed.");
        }
        Cmd::RecoveryPhrase => {
            let mut v = open()?;
            print_phrase(&v.new_recovery_phrase()?);
            println!("Your previous recovery phrase no longer works.");
        }
        Cmd::Recover => {
            let home = default_home();
            let phrase = match std::env::var("MOVV_RECOVERY") {
                Ok(p) => Zeroizing::new(p),
                Err(_) => Zeroizing::new(rpassword::prompt_password("Recovery phrase (12 words, hidden): ")?),
            };
            let pw = password("New vault password (12+ characters): ")?;
            if std::env::var("MOVV_PASSWORD").is_err() {
                let again = password("Repeat new password: ")?;
                ensure!(*pw == *again, "passwords don't match");
            }
            Vault::recover(&home, &phrase, &pw)?;
            println!("Vault recovered. Your new password is set; the recovery phrase still works.");
            println!("If someone else may have seen the phrase, run `movv recovery-phrase` to make a new one.");
        }
        Cmd::Serve { pairing } => {
            let v = Arc::new(Mutex::new(open()?));
            let notify: net::Notify = Arc::new(|e| match e {
                net::Event::PairRequest { name, device_id, code, tries, minutes } => {
                    println!("\nPairing request from \"{name}\"\n  device ID: {device_id}");
                    println!("  If you expect this, tell them this code: {code}  ({tries} tries, valid {minutes} minutes)");
                }
                net::Event::PairSucceeded { name } => println!("Paired with \"{name}\". It is now a trusted device."),
                net::Event::PairFailed { name, reason } => println!("Pairing with \"{name}\" failed: {reason}"),
                net::Event::PairingClosed { reason } => println!("Pairing {reason}."),
                net::Event::Changed { what } => println!("({what})"),
            });
            let svc = net::Service::start(v, notify).await?;
            println!("movv is running. Device ID: {}", svc.endpoint.id());
            if pairing {
                println!("Pairing is open for {} minutes.", svc.open_pairing() / 60);
            }
            println!("Press Ctrl+C to stop.");
            tokio::signal::ctrl_c().await?;
            svc.shutdown().await;
        }
        Cmd::Pair { device_id } => {
            let peer: iroh::PublicKey = device_id.trim().parse().map_err(|_| anyhow!("that is not a valid device ID"))?;
            let v = Arc::new(Mutex::new(open()?));
            let ep = net::endpoint(&v).await?;
            println!("Sending a pairing request to {} …", short(&peer.to_string()));
            let (tx, rx) = tokio::sync::mpsc::channel::<String>(1);
            let (ask_tx, mut ask_rx) = tokio::sync::mpsc::unbounded_channel::<()>();
            // Read codes from the terminal (hidden) or stdin when piped, on a blocking thread.
            std::thread::spawn(move || {
                use std::io::{BufRead, IsTerminal};
                while ask_rx.blocking_recv().is_some() {
                    let code = if std::io::stdin().is_terminal() {
                        rpassword::prompt_password("Enter the code: ").unwrap_or_default()
                    } else {
                        println!("Enter the code:");
                        let mut line = String::new();
                        let _ = std::io::stdin().lock().read_line(&mut line);
                        line.trim().to_string()
                    };
                    if tx.blocking_send(code).is_err() {
                        break;
                    }
                }
            });
            let name = net::pair(&v, &ep, peer, rx, move |their, err| {
                if let Some(e) = err {
                    println!("{e}");
                }
                println!("\"{their}\" is showing a 6-digit code.");
                let _ = ask_tx.send(());
            })
            .await?;
            println!("Paired with \"{name}\". It is now a trusted device.");
            ep.close().await;
        }
        Cmd::Devices => {
            let v = open()?;
            if v.state.devices.is_empty() {
                println!("No trusted devices yet. Use `movv pair <device-id>`.");
            }
            for (id, d) in &v.state.devices {
                println!("{:<24} {}  trusted {}", d.name, id, when(d.trusted_since));
            }
        }
        Cmd::Untrust { device } => {
            let mut v = open()?;
            let id = resolve_device(&v, &device)?;
            v.untrust(&id)?;
            println!("Removed. That device needs a new code to connect again.");
        }
        Cmd::Dirs => {
            let v = open()?;
            let me = v.me();
            for d in v.state.dirs.values() {
                let n = v.state.files.values().filter(|f| v.find_dir(&d.name).is_ok_and(|id| f.dir == id)).count();
                let kind = match d.kind {
                    DirKind::Personal => "personal".to_string(),
                    DirKind::Shared => format!("shared, you are {:?}", d.members.get(&me).copied().unwrap_or(Role::Viewer)).to_lowercase(),
                };
                let others: Vec<String> = d.members.keys().filter(|m| **m != me).map(|m| v.device_label(m)).collect();
                let with = if others.is_empty() { String::new() } else { format!(" · with {}", others.join(", ")) };
                println!("{:<20} {n} items · {kind}{with}", d.name);
            }
        }
        Cmd::Mkdir { name } => {
            let mut v = open()?;
            v.create_dir(&name)?;
            println!("Created shared directory '{name}'. Add people with `movv share \"{name}\" <device>`.");
        }
        Cmd::Ls { dir, folder } => {
            let v = open()?;
            let id = v.find_dir(&dir)?;
            let here = vault::valid_folder(folder.as_deref().unwrap_or(""))?;
            let subs: Vec<String> = v
                .folders(&id)
                .into_iter()
                .filter(|f| vault::split_path(f).0 == here && !f.is_empty())
                .collect();
            for s in &subs {
                println!("{}/", vault::split_path(s).1);
            }
            let mut files: Vec<_> = v.state.files.values().filter(|f| f.dir == id && f.folder == here).collect();
            files.sort_by(|a, b| a.name.cmp(&b.name));
            if files.is_empty() && subs.is_empty() {
                println!("(empty)");
            }
            for f in files {
                let status = match f.expires_at {
                    None => "kept".to_string(),
                    Some(t) => format!("temporary, {} days left", t.saturating_sub(vault::now()).div_ceil(86_400)),
                };
                println!("{:<32} {:>10}  {:<24} from {}", f.name, human(f.size), status, v.device_label(&f.added_by));
            }
        }
        Cmd::Share { dir, device, role } => {
            let mut v = open()?;
            let id = v.find_dir(&dir)?;
            let dev = resolve_device(&v, &device)?;
            let role: Role = role.parse()?;
            v.add_member(&id, &dev, role)?;
            println!("Shared '{dir}' with {} as {role:?}. Run `movv sync` (or keep `movv serve` running) to deliver.", v.device_label(&dev));
        }
        Cmd::Unshare { dir, device } => {
            let mut v = open()?;
            let id = v.find_dir(&dir)?;
            let dev = resolve_device(&v, &device)?;
            v.remove_member(&id, &dev)?;
            println!("Removed. Note: copies that device already received stay on it until it syncs.");
        }
        Cmd::Mkfolder { dir, folder } => {
            let mut v = open()?;
            let id = v.find_dir(&dir)?;
            let f = v.create_folder(&id, &folder)?;
            println!("Created folder '{f}' in '{dir}'.");
        }
        Cmd::Put { dir, path, to } => {
            let mut v = open()?;
            let id = v.find_dir(&dir)?;
            if path.is_dir() {
                let n = v.add_tree(&id, &to, &path)?;
                println!("Encrypted and added {n} file(s) to '{dir}'.");
            } else {
                v.add_file(&id, &to, &path)?;
                println!("Encrypted and added to '{dir}'.");
            }
            let queued = v.state.outbox.len();
            if queued > 0 {
                println!("{queued} delivery(ies) queued. Run `movv sync` to send now.");
            }
        }
        Cmd::Get { dir, name, out, force } => {
            let mut v = open()?;
            let d = v.find_dir(&dir)?;
            let f = v.find_path(&d, &name)?;
            v.export_file(&f, &out, force)?;
            println!("Decrypted to {} (this copy is not encrypted).", out.display());
        }
        Cmd::Cat { dir, name } => {
            let mut v = open()?;
            let d = v.find_dir(&dir)?;
            let f = v.find_path(&d, &name)?;
            print!("{}", v.read_text(&f)?.as_str());
            v.send_receipt(&f, vault::ReceiptKind::Opened);
        }
        Cmd::Notifications { last } => {
            let mut v = open()?;
            let n = v.state.notices.len();
            for x in v.state.notices.iter().skip(n.saturating_sub(last)) {
                println!("{} {:<11} {:<10} {}  ({})", if x.read { " " } else { "*" }, when(x.at), x.kind, x.title, x.detail);
            }
            if n == 0 {
                println!("No notifications.");
            }
            v.mark_read(&[])?;
        }
        Cmd::Write { dir, name } => {
            use std::io::Read;
            let mut v = open()?;
            let d = v.find_dir(&dir)?;
            let mut text = Zeroizing::new(String::new());
            std::io::stdin().take(vault::MAX_TEXT_BYTES as u64 + 1).read_to_string(&mut text).context("input must be UTF-8 text")?;
            match v.find_path(&d, &name) {
                Ok(f) => {
                    let base = v.state.files[&f].version;
                    let ver = v.update_text(&f, &text, base)?;
                    println!("Saved '{name}' (version {ver}).");
                }
                Err(_) => {
                    let (folder, file) = vault::split_path(&name);
                    v.create_text_file(&d, &folder, &file, &text)?;
                    println!("Created '{name}'.");
                }
            }
            if !v.state.outbox.is_empty() {
                println!("Run `movv sync` to send it to members now.");
            }
        }
        Cmd::Copy { dir, path, to_dir, to, contents, remove } => {
            let mut v = open()?;
            let d = v.find_dir(&dir)?;
            let t = v.find_dir(&to_dir)?;
            let verb = if remove { "Moved" } else { "Copied" };
            let tname = v.state.dirs[&t].name.clone();
            match v.find_path(&d, &path) {
                Ok(f) => {
                    v.copy_file(&f, &t, &to, remove)?;
                    println!("{verb} {path} to {tname}.");
                }
                Err(_) => {
                    let folder = vault::valid_folder(&path)?;
                    ensure!(folder.is_empty() || v.folders(&d).contains(&folder), "no file or folder named '{path}' in {dir}");
                    let n = v.copy_folder(&d, &folder, &t, &to, !contents && !folder.is_empty(), remove)?;
                    println!("{verb} {n} file(s) to {tname}.");
                }
            }
            if v.state.dirs[&t].kind == DirKind::Shared {
                println!("Members get them on the next sync.");
            }
        }
        Cmd::Keep { dir, name } => {
            let mut v = open()?;
            let d = v.find_dir(&dir)?;
            let f = v.find_path(&d, &name)?;
            v.keep_file(&f)?;
            println!("Kept. It won't expire.");
        }
        Cmd::Rmdir { dir, yes } => {
            let mut v = open()?;
            let d = v.find_dir(&dir)?;
            let x = v.state.dirs[&d].clone();
            let n = v.state.files.values().filter(|f| f.dir == d).count();
            let what = if x.kind == DirKind::Shared && x.owner != v.me() { "Leave" } else { "Delete" };
            ensure!(yes, "{what} '{}' and remove its {n} file(s) from this device? Run again with --yes to confirm.", x.name);
            v.delete_dir(&d)?;
            println!("{}", if what == "Leave" { "Left. The owner is told on the next sync." } else if x.kind == DirKind::Shared { "Deleted. Members remove their copies on the next sync." } else { "Deleted." });
        }
        Cmd::Rmfolder { dir, folder } => {
            let mut v = open()?;
            let d = v.find_dir(&dir)?;
            let n = v.delete_folder(&d, &folder)?;
            println!("Deleted the folder and {n} file(s) from this device.");
        }
        Cmd::Rm { dir, name } => {
            let mut v = open()?;
            let d = v.find_dir(&dir)?;
            let f = v.find_path(&d, &name)?;
            let queued = v.state.outbox.len();
            v.delete_file(&f)?;
            if v.state.outbox.len() > queued {
                println!("Deleted for everyone in '{dir}'. Run `movv sync` (or keep `movv serve` running) to tell the other devices.");
            } else {
                println!("Deleted from this device.");
            }
        }
        Cmd::Sync => {
            let v = Arc::new(Mutex::new(open()?));
            let ep = net::endpoint(&v).await?;
            let reports = net::sync(&v, &ep).await?;
            let mut sent = 0;
            for r in &reports {
                sent += r.delivered;
                match &r.error {
                    None if r.delivered > 0 => println!("Delivered {} item(s) to {}.", r.delivered, r.device),
                    None => {}
                    Some(e) => println!("{}: not delivered yet ({e})", r.device),
                }
            }
            let left = v.lock().unwrap().state.outbox.len();
            println!("Sent {sent}. {left} still waiting for devices that are offline.");
            ep.close().await;
        }
        Cmd::Audit { last } => {
            let v = open()?;
            let entries = v.audit_entries().context("AUDIT LOG FAILED VERIFICATION")?;
            let skip = entries.len().saturating_sub(last);
            for e in &entries[skip..] {
                println!("#{:<4} {:<12} {:<24} {}", e.seq, when(e.time), e.event, e.details);
            }
            println!("Verified {} entries: signatures and hash chain are intact.", entries.len());
        }
        Cmd::Gc => {
            let mut v = Vault::unlock(&default_home(), &password("Vault password: ")?)?;
            let n = v.purge_expired()?;
            println!("Cleared {n} expired file(s).");
        }
    }
    Ok(())
}
