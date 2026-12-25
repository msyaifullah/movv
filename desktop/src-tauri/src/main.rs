//! movv desktop app (macOS, Windows, Linux). A thin layer over the movv core:
//! every security decision lives in the core, this file only adapts it to the UI.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use movv::net::{self, Event, Notify, Service, Shared};
use movv::vault::{self, AuditEntry, DirKind, Notice, NoticePrefs, Role, Vault};
use serde::Serialize;
use tauri::{
    AppHandle, Emitter, Manager, State, WindowEvent,
    menu::{Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt};
use tauri_plugin_clipboard_manager::ClipboardExt;
use tauri_plugin_notification::NotificationExt;
use zeroize::Zeroizing;

#[derive(Default)]
struct App {
    vault: Mutex<Option<Shared>>,
    service: tokio::sync::Mutex<Option<Service>>,
    pair_tx: Mutex<Option<tokio::sync::mpsc::Sender<String>>>,
    /// A recovery phrase shown to the user but not yet confirmed. It only takes effect once confirmed.
    pending_phrase: Mutex<Option<Zeroizing<String>>>,
}

type Res<T> = Result<T, String>;

fn err(e: impl std::fmt::Display) -> String {
    format!("{e:#}")
}

fn shared(app: &App) -> Res<Shared> {
    app.vault.lock().unwrap().clone().ok_or_else(|| "The vault is locked.".to_string())
}

fn with<T>(app: &App, f: impl FnOnce(&mut Vault) -> anyhow::Result<T>) -> Res<T> {
    let s = shared(app)?;
    let mut g = s.lock().unwrap_or_else(|e| e.into_inner());
    f(&mut g).map_err(err)
}

// ---------- views sent to the UI ----------

#[derive(Serialize)]
struct Status {
    initialized: bool,
    unlocked: bool,
    device_name: Option<String>,
    device_id: Option<String>,
    pairing_left: Option<u64>,
    queued: usize,
    pending_devices: usize,
    has_recovery: bool,
    unread: usize,
    /// This build runs on macOS, so Touch ID unlock can be offered.
    touchid_supported: bool,
    /// Touch ID unlock is turned on for this vault.
    touchid: bool,
}

#[derive(Serialize)]
struct DirSummary {
    id: String,
    name: String,
    personal: bool,
    is_main: bool,
    role: Option<Role>,
    members: Vec<String>,
    items: usize,
    temporary: usize,
    last_activity: Option<u64>,
}

#[derive(Serialize)]
struct MemberView {
    id: String,
    label: String,
    role: Role,
    is_me: bool,
    trusted: bool,
}

#[derive(Serialize)]
struct FileView {
    id: String,
    name: String,
    size: u64,
    added_by: String,
    added_at: u64,
    expires_at: Option<u64>,
    version: u64,
    edited_at: Option<u64>,
    folder: String,
    dir: String,
    dir_name: String,
    edited_by: Option<String>,
    author: String,
    signed: bool,
    mine: bool,
    delivered: usize,
    recipients: usize,
}

fn file_view(v: &Vault, fid: &str, f: &vault::FileMeta) -> FileView {
    let me = v.me();
    let d = v.state.dirs.get(&f.dir);
    FileView {
        id: fid.to_string(),
        name: f.name.clone(),
        size: f.size,
        added_by: if f.added_by == me { "You".into() } else { v.device_label(&f.added_by) },
        added_at: f.added_at,
        expires_at: f.expires_at,
        version: f.version,
        edited_at: f.edited_at,
        folder: f.folder.clone(),
        dir: f.dir.clone(),
        dir_name: d.map(|d| d.name.clone()).unwrap_or_default(),
        edited_by: f.edited_by.as_deref().map(|x| v.person(x)),
        author: v.person(if f.author.is_empty() { &f.added_by } else { &f.author }),
        signed: !f.sig.is_empty(),
        mine: f.author == me,
        delivered: f.delivered_to.len(),
        recipients: d.map(|d| d.members.keys().filter(|m| **m != me && v.state.devices.contains_key(*m)).count()).unwrap_or(0),
    }
}

#[derive(Serialize)]
struct SubFolder {
    name: String,
    path: String,
    items: usize,
}

#[derive(Serialize)]
struct DirView {
    id: String,
    name: String,
    folder: String,
    subfolders: Vec<SubFolder>,
    personal: bool,
    /// The main personal directory ("My vault"), which never leaves this computer.
    is_main: bool,
    /// The owner can share it (a personal directory other than the main one, or a shared one).
    can_share: bool,
    role: Option<Role>,
    is_owner: bool,
    members: Vec<MemberView>,
    files: Vec<FileView>,
    can_invite: Vec<DeviceView>,
}

#[derive(Serialize)]
struct DeviceView {
    id: String,
    name: String,
    trusted_since: u64,
    queued: usize,
}

#[derive(Serialize)]
struct AuditView {
    verified: bool,
    error: Option<String>,
    entries: Vec<AuditEntry>,
}

fn summary(v: &Vault, id: &str) -> DirSummary {
    let d = &v.state.dirs[id];
    let me = v.me();
    let files: Vec<_> = v.state.files.values().filter(|f| f.dir == id).collect();
    DirSummary {
        id: id.to_string(),
        name: d.name.clone(),
        personal: d.kind == DirKind::Personal,
        is_main: id == v.state.main_dir,
        role: d.members.get(&me).copied(),
        members: d.members.keys().filter(|m| **m != me).map(|m| v.device_label(m)).collect(),
        items: files.len(),
        temporary: files.iter().filter(|f| f.expires_at.is_some()).count(),
        last_activity: files.iter().map(|f| f.added_at).max().or(Some(d.created)),
    }
}

// ---------- commands ----------

#[tauri::command]
async fn status(app: State<'_, App>) -> Res<Status> {
    let initialized = Vault::exists(&vault::default_home());
    let pairing_left = app.service.lock().await.as_ref().and_then(|s| s.pairing_left());
    let s = app.vault.lock().unwrap().clone();
    let unread = s.as_ref().map(|s| s.lock().unwrap_or_else(|e| e.into_inner()).unread_notices()).unwrap_or(0);
    let (device_name, device_id, queued, pending_devices) = match &s {
        Some(s) => {
            let g = s.lock().unwrap_or_else(|e| e.into_inner());
            let mut peers: Vec<_> = g.state.outbox.iter().map(|o| o.peer().to_string()).collect();
            peers.sort();
            peers.dedup();
            (Some(g.state.device_name.clone()), Some(g.me()), g.state.outbox.len(), peers.len())
        }
        None => (None, None, 0, 0),
    };
    let has_recovery = Vault::has_recovery(&vault::default_home());
    let touchid_supported = movv::touchid::supported();
    let touchid = Vault::has_touch_id(&vault::default_home());
    Ok(Status { initialized, unlocked: s.is_some(), device_name, device_id, pairing_left, queued, pending_devices, has_recovery, unread, touchid_supported, touchid })
}

/// What a desktop alert says. With "hide file names" on it names no file or person.
fn alert_text(n: &Notice, p: &NoticePrefs) -> (String, String) {
    if !p.hide_names {
        return (n.title.clone(), n.detail.clone());
    }
    let t = match n.kind.as_str() {
        "opened" => "A file of yours was opened",
        "saved" => "Someone saved a copy of a file of yours",
        "delivered" => "A file was delivered",
        "changed" | "added" => "A shared file changed",
        "expiring" => "A received file will be removed soon",
        "pairing" => "A device wants to connect",
        "refused" => "A device was refused",
        _ => "movv",
    };
    (t.to_string(), "Open movv to see more".to_string())
}

async fn start(app: &AppHandle, state: &App, mut v: Vault) -> Res<()> {
    let h = app.clone();
    v.on_notice = Some(Box::new(move |n: &Notice, p: &NoticePrefs| {
        let _ = h.emit("movv-notice", n.clone());
        if p.desktop {
            let (title, body) = alert_text(n, p);
            let _ = h.notification().builder().title(title).body(body).show();
        }
    }));
    let s: Shared = Arc::new(Mutex::new(v));
    let h = app.clone();
    let notify: Notify = Arc::new(move |e: Event| {
        let _ = h.emit("movv-event", e);
    });
    let svc = Service::start(s.clone(), notify).await.map_err(err)?;
    *state.vault.lock().unwrap() = Some(s);
    *state.service.lock().await = Some(svc);
    Ok(())
}

/// Create the vault. Returns a recovery phrase to show; it takes effect after `recovery_confirm`.
#[tauri::command]
async fn init(app: AppHandle, state: State<'_, App>, name: String, password: String) -> Res<String> {
    let pw = Zeroizing::new(password);
    let v = tokio::task::spawn_blocking(move || Vault::init(&vault::default_home(), &pw, &name)).await.map_err(err)?.map_err(err)?;
    start(&app, &state, v).await?;
    let phrase = vault::generate_recovery_phrase().map_err(err)?;
    let out = phrase.to_string();
    *state.pending_phrase.lock().unwrap() = Some(phrase);
    Ok(out)
}

/// Start making a new recovery phrase (asks for the password again).
#[tauri::command]
async fn recovery_begin(state: State<'_, App>, password: String) -> Res<String> {
    let s = shared(&state)?;
    let pw = Zeroizing::new(password);
    tokio::task::spawn_blocking(move || s.lock().unwrap_or_else(|e| e.into_inner()).check_password(&pw)).await.map_err(err)?.map_err(err)?;
    let phrase = vault::generate_recovery_phrase().map_err(err)?;
    let out = phrase.to_string();
    *state.pending_phrase.lock().unwrap() = Some(phrase);
    Ok(out)
}

/// The user has saved the phrase: make it the vault's recovery phrase.
#[tauri::command]
async fn recovery_save(state: State<'_, App>) -> Res<()> {
    let phrase = state.pending_phrase.lock().unwrap().clone().ok_or("Start again: no recovery phrase is waiting.")?;
    let s = shared(&state)?;
    tokio::task::spawn_blocking(move || s.lock().unwrap_or_else(|e| e.into_inner()).set_recovery_phrase(&phrase)).await.map_err(err)?.map_err(err)?;
    state.pending_phrase.lock().unwrap().take();
    Ok(())
}

/// Save the waiting phrase to a file the user picked (readable only by them on macOS and Linux).
#[tauri::command(async)]
fn recovery_export(state: State<'_, App>, path: String) -> Res<()> {
    let phrase = state.pending_phrase.lock().unwrap().clone().ok_or("Start again: no recovery phrase is waiting.")?;
    let mut text = Zeroizing::new(String::from("movv recovery phrase\n\nAnyone with these 12 words can open your movv vault. Keep this file private.\n\n"));
    for (i, w) in phrase.split(' ').enumerate() {
        text.push_str(&format!("{:>2}. {w}\n", i + 1));
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    use std::io::Write;
    o.open(&path).and_then(|mut f| f.write_all(text.as_bytes())).map_err(err)?;
    with(&state, |v| v.audit("recovery_phrase_exported", format!("saved to {path}")))
}

#[tauri::command(async)]
fn recovery_cancel(state: State<'_, App>) {
    state.pending_phrase.lock().unwrap().take();
}

/// Forgot the password: open the vault with the recovery phrase and set a new password.
#[tauri::command]
async fn recover(app: AppHandle, state: State<'_, App>, phrase: String, password: String) -> Res<()> {
    if state.vault.lock().unwrap().is_some() {
        return Err("The vault is already unlocked.".into());
    }
    let (phrase, pw) = (Zeroizing::new(phrase), Zeroizing::new(password));
    let v = tokio::task::spawn_blocking(move || Vault::recover(&vault::default_home(), &phrase, &pw)).await.map_err(err)?.map_err(err)?;
    start(&app, &state, v).await
}

#[tauri::command]
async fn unlock(app: AppHandle, state: State<'_, App>, password: String) -> Res<()> {
    if state.vault.lock().unwrap().is_some() {
        return Ok(());
    }
    let pw = Zeroizing::new(password);
    let v = tokio::task::spawn_blocking(move || -> anyhow::Result<Vault> {
        let mut v = Vault::unlock(&vault::default_home(), &pw)?;
        v.purge_expired()?;
        Ok(v)
    })
    .await
    .map_err(err)?
    .map_err(err)?;
    start(&app, &state, v).await
}

/// Unlock with Touch ID (macOS shows its own prompt). The password always works too.
#[tauri::command]
async fn unlock_touchid(app: AppHandle, state: State<'_, App>) -> Res<()> {
    if state.vault.lock().unwrap().is_some() {
        return Ok(());
    }
    let v = tokio::task::spawn_blocking(move || -> anyhow::Result<Vault> {
        let mut v = Vault::unlock_touch_id(&vault::default_home())?;
        v.purge_expired()?;
        Ok(v)
    })
    .await
    .map_err(err)?
    .map_err(err)?;
    start(&app, &state, v).await
}

/// Turn Touch ID unlock on (needs the password) or off.
#[tauri::command]
async fn set_touchid(state: State<'_, App>, on: bool, password: Option<String>) -> Res<()> {
    let s = shared(&state)?;
    let pw = Zeroizing::new(password.unwrap_or_default());
    tokio::task::spawn_blocking(move || -> anyhow::Result<()> {
        let mut v = s.lock().unwrap_or_else(|e| e.into_inner());
        if on { v.enable_touch_id(&pw) } else { v.disable_touch_id() }
    })
    .await
    .map_err(err)?
    .map_err(err)
}

async fn lock_vault(state: &App) {
    *state.pair_tx.lock().unwrap() = None;
    if let Some(svc) = state.service.lock().await.take() {
        svc.shutdown().await;
    }
    state.pending_phrase.lock().unwrap().take();
    // Dropping the last reference zeroes the keys and releases the vault lock file.
    state.vault.lock().unwrap().take();
}

#[tauri::command]
async fn lock(state: State<'_, App>) -> Res<()> {
    lock_vault(&state).await;
    Ok(())
}

// ---------- background mode, tray and settings ----------

#[derive(Serialize, serde::Deserialize, Clone)]
struct Prefs {
    /// Closing the window keeps movv running in the menu bar / tray so files keep arriving.
    keep_running: bool,
    /// Lock the vault after this many minutes without activity (0 = never).
    lock_minutes: u32,
}

impl Default for Prefs {
    fn default() -> Self {
        Prefs { keep_running: true, lock_minutes: 15 }
    }
}

fn prefs_path(app: &AppHandle) -> Option<PathBuf> {
    app.path().app_config_dir().ok().map(|d| d.join("prefs.json"))
}

fn load_prefs(app: &AppHandle) -> Prefs {
    prefs_path(app).and_then(|p| std::fs::read(p).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

#[derive(Serialize)]
struct Settings {
    keep_running: bool,
    lock_minutes: u32,
    start_at_login: bool,
    version: String,
}

#[tauri::command(async)]
fn get_settings(app: AppHandle) -> Res<Settings> {
    let p = load_prefs(&app);
    Ok(Settings {
        keep_running: p.keep_running,
        lock_minutes: p.lock_minutes,
        start_at_login: app.autolaunch().is_enabled().unwrap_or(false),
        version: app.package_info().version.to_string(),
    })
}

#[tauri::command(async)]
fn set_settings(app: AppHandle, keep_running: bool, lock_minutes: u32, start_at_login: bool) -> Res<()> {
    let allowed = [0, 5, 15, 30, 60, 240];
    if !allowed.contains(&lock_minutes) {
        return Err("Choose one of the listed lock times.".into());
    }
    let p = Prefs { keep_running, lock_minutes };
    let path = prefs_path(&app).ok_or("Can't find the settings folder.")?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(err)?;
    }
    std::fs::write(&path, serde_json::to_vec_pretty(&p).map_err(err)?).map_err(err)?;
    let al = app.autolaunch();
    if start_at_login { al.enable().map_err(err)? } else if al.is_enabled().unwrap_or(false) { al.disable().map_err(err)? }
    Ok(())
}

fn show_window(app: &AppHandle) {
    if let Some(w) = app.get_webview_window("main") {
        let _ = w.unminimize();
        let _ = w.show();
        let _ = w.set_focus();
    }
}

fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, "open", "Open movv", true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", "Lock vault", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Quit movv", true, None::<&str>)?;
    let sep = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&open, &lock, &sep, &quit])?;
    let mut tray = TrayIconBuilder::with_id("movv").tooltip("movv").menu(&menu).show_menu_on_left_click(false);
    if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.on_menu_event(|app, e| match e.id.as_ref() {
        "open" => show_window(app),
        "lock" => {
            let h = app.clone();
            tauri::async_runtime::spawn(async move {
                lock_vault(&h.state::<App>()).await;
                let _ = h.emit("vault-locked", ());
            });
        }
        "quit" => {
            let h = app.clone();
            tauri::async_runtime::spawn(async move {
                lock_vault(&h.state::<App>()).await;
                h.exit(0);
            });
        }
        _ => {}
    })
    .on_tray_icon_event(|tray, e| {
        if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = e {
            show_window(tray.app_handle());
        }
    })
    .build(app)?;
    Ok(())
}

#[tauri::command(async)]
fn home(state: State<'_, App>) -> Res<Vec<DirSummary>> {
    with(&state, |v| {
        let mut out: Vec<DirSummary> = v.state.dirs.keys().map(|id| summary(v, id)).collect();
        out.sort_by(|a, b| b.personal.cmp(&a.personal).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        Ok(out)
    })
}

#[tauri::command(async)]
fn dir(state: State<'_, App>, id: String, folder: Option<String>) -> Res<DirView> {
    with(&state, |v| {
        let d = v.state.dirs.get(&id).ok_or_else(|| anyhow::anyhow!("That directory no longer exists."))?;
        let here = vault::valid_folder(folder.as_deref().unwrap_or(""))?;
        let all = v.folders(&id);
        anyhow::ensure!(here.is_empty() || all.contains(&here), "That folder no longer exists.");
        let subfolders = all
            .iter()
            .filter(|f| vault::split_path(f).0 == here)
            .map(|f| SubFolder {
                name: vault::split_path(f).1,
                path: f.clone(),
                items: v.state.files.values().filter(|x| x.dir == id && (x.folder == *f || x.folder.starts_with(&format!("{f}/")))).count(),
            })
            .collect();
        let me = v.me();
        let mut members: Vec<MemberView> = d
            .members
            .iter()
            .map(|(m, r)| MemberView {
                id: m.clone(),
                label: if *m == me { v.state.device_name.clone() } else { v.device_label(m) },
                role: *r,
                is_me: *m == me,
                trusted: v.is_trusted(m),
            })
            .collect();
        members.sort_by(|a, b| b.role.cmp(&a.role).then(a.label.cmp(&b.label)));
        let mut files: Vec<FileView> = v
            .state
            .files
            .iter()
            .filter(|(_, f)| f.dir == id && f.folder == here)
            .map(|(fid, f)| file_view(v, fid, f))
            .collect();
        files.sort_by_key(|a| a.name.to_lowercase());
        let can_invite = v
            .state
            .devices
            .iter()
            .filter(|(k, _)| !d.members.contains_key(*k))
            .map(|(k, dv)| DeviceView { id: k.clone(), name: dv.name.clone(), trusted_since: dv.trusted_since, queued: 0 })
            .collect();
        Ok(DirView {
            id: id.clone(),
            name: d.name.clone(),
            folder: here,
            subfolders,
            personal: d.kind == DirKind::Personal,
            is_main: id == v.state.main_dir,
            can_share: v.can_share(&id),
            role: d.members.get(&me).copied(),
            is_owner: d.owner == me && d.kind == DirKind::Shared,
            members,
            files,
            can_invite,
        })
    })
}

#[derive(Serialize)]
struct NoticeList {
    unread: usize,
    items: Vec<Notice>,
}

#[tauri::command(async)]
fn notices(state: State<'_, App>) -> Res<NoticeList> {
    with(&state, |v| Ok(NoticeList { unread: v.unread_notices(), items: v.state.notices.iter().rev().cloned().collect() }))
}

#[tauri::command(async)]
fn mark_read(state: State<'_, App>, ids: Vec<u64>) -> Res<()> {
    with(&state, |v| v.mark_read(&ids))
}

#[tauri::command(async)]
fn clear_notices(state: State<'_, App>) -> Res<()> {
    with(&state, |v| v.clear_notices())
}

#[tauri::command(async)]
fn get_notice_prefs(state: State<'_, App>) -> Res<NoticePrefs> {
    with(&state, |v| Ok(v.state.settings.notices.clone()))
}

#[tauri::command(async)]
fn set_notice_prefs(state: State<'_, App>, prefs: NoticePrefs) -> Res<()> {
    with(&state, |v| v.set_notice_prefs(prefs))
}

/// Every file in the vault (newest first), or only temporary ones: the "All items" and "Received" views.
#[tauri::command(async)]
fn all_files(state: State<'_, App>, temporary: bool) -> Res<Vec<FileView>> {
    with(&state, |v| {
        let mut out: Vec<FileView> =
            v.state.files.iter().filter(|(_, f)| !temporary || f.expires_at.is_some()).map(|(id, f)| file_view(v, id, f)).collect();
        out.sort_by_key(|f| std::cmp::Reverse(f.edited_at.unwrap_or(f.added_at)));
        out.truncate(1000);
        Ok(out)
    })
}

/// The last audit entries that mention a file.
#[tauri::command(async)]
fn file_activity(state: State<'_, App>, file: String) -> Res<Vec<AuditEntry>> {
    with(&state, |v| {
        let f = v.state.files.get(&file).ok_or_else(|| anyhow::anyhow!("That file no longer exists."))?;
        let name = vault::join_folder(&f.folder, &f.name);
        let dname = v.state.dirs.get(&f.dir).map(|d| d.name.clone()).unwrap_or_default();
        // Entries name the file and its directory ("… .env in Engineering", "… from My vault to Secrets").
        let mut out: Vec<AuditEntry> =
            v.audit_entries()?.into_iter().filter(|e| e.details.contains(&name) && e.details.contains(&dname)).collect();
        out.reverse();
        out.truncate(6);
        Ok(out)
    })
}

/// Copy a secret value; it is cleared from the clipboard after 30 seconds if nothing else was copied since.
#[tauri::command(async)]
fn copy_secret(app: AppHandle, text: String) -> Res<()> {
    let text = Zeroizing::new(text);
    app.clipboard().write_text(text.to_string()).map_err(err)?;
    let h = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(30)).await;
        if h.clipboard().read_text().ok().is_some_and(|now| *now == *text) {
            let _ = h.clipboard().write_text(String::new());
        }
    });
    Ok(())
}

#[derive(Serialize)]
struct Target {
    id: String,
    name: String,
    personal: bool,
    is_main: bool,
    members: usize,
}

/// Directories this device can add files to (places to copy or move something into).
#[tauri::command(async)]
fn targets(state: State<'_, App>) -> Res<Vec<Target>> {
    with(&state, |v| {
        let me = v.me();
        let mut out: Vec<Target> = v
            .state
            .dirs
            .iter()
            .filter(|(_, d)| d.members.get(&me).is_some_and(|r| r.can_write()))
            .map(|(id, d)| Target { id: id.clone(), name: d.name.clone(), personal: d.kind == DirKind::Personal, is_main: *id == v.state.main_dir, members: d.members.len() - 1 })
            .collect();
        out.sort_by(|a, b| a.personal.cmp(&b.personal).then(a.name.to_lowercase().cmp(&b.name.to_lowercase())));
        Ok(out)
    })
}

/// Copy or move a file (`file`) or a folder (`folder`, "" = everything) into another directory.
#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn copy_item(
    state: State<'_, App>,
    file: Option<String>,
    dir: String,
    folder: Option<String>,
    to_dir: String,
    to_folder: String,
    keep_name: bool,
    remove: bool,
) -> Res<usize> {
    let s = shared(&state)?;
    tokio::task::spawn_blocking(move || -> anyhow::Result<usize> {
        // Re-encrypting is the slow part; the vault is held only to plan and to commit.
        let lock = || s.lock().unwrap_or_else(|e| e.into_inner());
        let plan = match file {
            Some(f) => lock().plan_copy_file(&f, &to_dir, &to_folder, remove)?,
            None => lock().plan_copy_folder(&dir, folder.as_deref().unwrap_or(""), &to_dir, &to_folder, keep_name, remove)?,
        };
        let ready = plan.run()?;
        lock().commit_copy(ready)
    })
    .await
    .map_err(err)?
    .map_err(err)
}

#[tauri::command(async)]
fn create_dir(state: State<'_, App>, name: String) -> Res<String> {
    with(&state, |v| v.create_dir(&name))
}

#[tauri::command]
async fn add_files(state: State<'_, App>, dir: String, folder: String, paths: Vec<String>) -> Res<usize> {
    let s = shared(&state)?;
    tokio::task::spawn_blocking(move || -> Res<usize> {
        // Encrypting is the slow part; the vault is held only to check and to record each file.
        let lock = || s.lock().unwrap_or_else(|e| e.into_inner());
        let mut n = 0;
        for p in paths {
            let job = lock().prepare_add(&dir, &folder, &PathBuf::from(&p)).map_err(err)?;
            let ready = job.run().map_err(err)?;
            lock().commit_add(ready).map_err(err)?;
            n += 1;
        }
        Ok(n)
    })
    .await
    .map_err(err)?
}

/// Add a folder from this computer, with everything inside it.
#[tauri::command]
async fn add_folder(state: State<'_, App>, dir: String, folder: String, path: String) -> Res<usize> {
    let s = shared(&state)?;
    tokio::task::spawn_blocking(move || -> Res<usize> {
        let lock = || s.lock().unwrap_or_else(|e| e.into_inner());
        let plan = vault::plan_tree(&folder, &PathBuf::from(path)).map_err(err)?;
        let mut n = 0;
        for (into, p) in &plan.files {
            let job = match lock().prepare_add(&dir, into, p) {
                Ok(j) => j,
                Err(e) if e.to_string().contains("already exists") => continue,
                Err(e) => return Err(err(e)),
            };
            let ready = job.run().map_err(err)?;
            lock().commit_add(ready).map_err(err)?;
            n += 1;
        }
        lock().add_folders(&dir, &plan.empty).map_err(err)?;
        Ok(n)
    })
    .await
    .map_err(err)?
}

#[tauri::command(async)]
fn create_folder(state: State<'_, App>, dir: String, folder: String) -> Res<String> {
    with(&state, |v| {
        let f = v.create_folder(&dir, &folder)?;
        v.save()?;
        Ok(f)
    })
}

#[tauri::command]
async fn export_file(state: State<'_, App>, file: String, path: String) -> Res<()> {
    let s = shared(&state)?;
    tokio::task::spawn_blocking(move || {
        // The save dialog has already asked about replacing an existing file. Decrypting runs
        // without holding the vault.
        let out = PathBuf::from(path);
        let blob = s.lock().unwrap_or_else(|e| e.into_inner()).open_blob(&file).map_err(err)?;
        vault::export_to(&blob, &out).map_err(err)?;
        s.lock().unwrap_or_else(|e| e.into_inner()).export_done(&file, &out).map_err(err)
    })
    .await
    .map_err(err)?
}

#[derive(Serialize)]
struct TextView {
    id: String,
    name: String,
    dir: String,
    dir_name: String,
    folder: String,
    content: String,
    version: u64,
    can_edit: bool,
    edited_by: Option<String>,
    edited_at: Option<u64>,
}

#[tauri::command(async)]
fn create_text(state: State<'_, App>, dir: String, folder: String, name: String, content: String) -> Res<String> {
    let content = Zeroizing::new(content);
    with(&state, |v| v.create_text_file(&dir, &folder, &name, &content))
}

#[tauri::command(async)]
fn read_text(state: State<'_, App>, file: String) -> Res<TextView> {
    with(&state, |v| {
        let f = v.state.files.get(&file).ok_or_else(|| anyhow::anyhow!("That file no longer exists."))?.clone();
        let content = v.read_text(&file)?;
        v.send_receipt(&file, vault::ReceiptKind::Opened);
        let me = v.me();
        Ok(TextView {
            id: file.clone(),
            name: f.name.clone(),
            dir: f.dir.clone(),
            dir_name: v.state.dirs.get(&f.dir).map(|d| d.name.clone()).unwrap_or_default(),
            folder: f.folder.clone(),
            content: content.to_string(),
            version: f.version,
            can_edit: v.role_of(&f.dir, &me).is_some_and(|r| r.can_write()),
            edited_by: f.edited_by.as_deref().map(|d| if d == me { "You".to_string() } else { v.device_label(d) }),
            edited_at: f.edited_at,
        })
    })
}

#[tauri::command(async)]
fn save_text(state: State<'_, App>, file: String, content: String, base_version: u64) -> Res<u64> {
    let content = Zeroizing::new(content);
    with(&state, |v| v.update_text(&file, &content, base_version))
}

#[tauri::command(async)]
fn keep_file(state: State<'_, App>, file: String) -> Res<()> {
    with(&state, |v| v.keep_file(&file))
}

#[tauri::command(async)]
fn delete_file(state: State<'_, App>, file: String) -> Res<()> {
    with(&state, |v| v.delete_file(&file))
}

#[tauri::command(async)]
fn delete_dir(state: State<'_, App>, dir: String) -> Res<()> {
    with(&state, |v| v.delete_dir(&dir))
}

#[tauri::command(async)]
fn delete_folder(state: State<'_, App>, dir: String, folder: String) -> Res<usize> {
    with(&state, |v| v.delete_folder(&dir, &folder))
}

#[tauri::command(async)]
fn share(state: State<'_, App>, dir: String, device: String, role: String) -> Res<()> {
    with(&state, |v| v.add_member(&dir, &device, role.parse()?))
}

#[tauri::command(async)]
fn unshare(state: State<'_, App>, dir: String, device: String) -> Res<()> {
    with(&state, |v| v.remove_member(&dir, &device))
}

#[tauri::command(async)]
fn devices(state: State<'_, App>) -> Res<Vec<DeviceView>> {
    with(&state, |v| {
        let mut out: Vec<DeviceView> = v
            .state
            .devices
            .iter()
            .map(|(k, d)| DeviceView {
                id: k.clone(),
                name: d.name.clone(),
                trusted_since: d.trusted_since,
                queued: v.state.outbox.iter().filter(|o| o.peer() == k).count(),
            })
            .collect();
        out.sort_by_key(|a| a.name.to_lowercase());
        Ok(out)
    })
}

#[tauri::command(async)]
fn untrust(state: State<'_, App>, device: String) -> Res<()> {
    with(&state, |v| v.untrust(&device))
}

#[tauri::command]
async fn open_pairing(state: State<'_, App>) -> Res<u64> {
    state.service.lock().await.as_ref().map(|s| s.open_pairing()).ok_or_else(|| "The vault is locked.".into())
}

#[tauri::command]
async fn close_pairing(state: State<'_, App>) -> Res<()> {
    if let Some(s) = state.service.lock().await.as_ref() {
        s.close_pairing();
    }
    Ok(())
}

#[derive(Serialize, Clone)]
struct NeedCode {
    name: String,
    error: Option<String>,
}

#[derive(Serialize, Clone)]
struct PairOutcome {
    ok: bool,
    name: Option<String>,
    error: Option<String>,
}

#[tauri::command]
async fn pair_start(app: AppHandle, state: State<'_, App>, device_id: String) -> Res<()> {
    let peer: iroh::PublicKey = device_id.trim().parse().map_err(|_| "That isn't a valid device ID.".to_string())?;
    let s = shared(&state)?;
    let ep = state.service.lock().await.as_ref().map(|svc| svc.endpoint.clone()).ok_or("The vault is locked.")?;
    let (tx, rx) = tokio::sync::mpsc::channel::<String>(1);
    *state.pair_tx.lock().unwrap() = Some(tx);
    let h = app.clone();
    tauri::async_runtime::spawn(async move {
        let h2 = h.clone();
        let res = net::pair(&s, &ep, peer, rx, move |name, error| {
            let _ = h2.emit("pair-need-code", NeedCode { name: name.to_string(), error });
        })
        .await;
        let out = match res {
            Ok(name) => PairOutcome { ok: true, name: Some(name), error: None },
            Err(e) => PairOutcome { ok: false, name: None, error: Some(err(e)) },
        };
        let _ = h.emit("pair-outgoing", out);
        if let Some(st) = h.try_state::<App>() {
            *st.pair_tx.lock().unwrap() = None;
        }
    });
    Ok(())
}

#[tauri::command]
async fn pair_code(state: State<'_, App>, code: String) -> Res<()> {
    let tx = state.pair_tx.lock().unwrap().clone().ok_or("No pairing request is waiting for a code.")?;
    tx.send(code).await.map_err(|_| "The pairing request has ended.".to_string())
}

#[tauri::command(async)]
fn pair_cancel(state: State<'_, App>) -> Res<()> {
    *state.pair_tx.lock().unwrap() = None;
    Ok(())
}

#[tauri::command(async)]
fn audit(state: State<'_, App>) -> Res<AuditView> {
    with(&state, |v| {
        Ok(match v.audit_entries() {
            Ok(mut entries) => {
                entries.reverse();
                AuditView { verified: true, error: None, entries }
            }
            Err(e) => AuditView { verified: false, error: Some(err(e)), entries: vec![] },
        })
    })
}

#[tauri::command]
async fn sync_now(state: State<'_, App>) -> Res<Vec<net::SyncReport>> {
    let s = shared(&state)?;
    let ep = state.service.lock().await.as_ref().map(|svc| svc.endpoint.clone()).ok_or("The vault is locked.")?;
    net::sync(&s, &ep).await.map_err(err)
}

fn main() {
    movv::harden_process();
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_autostart::init(MacosLauncher::LaunchAgent, Some(vec!["--hidden"])))
        .manage(App::default())
        .setup(|app| {
            if let Err(e) = setup_tray(app) {
                // No tray on this desktop (some Linux setups): closing the window then quits.
                eprintln!("tray unavailable: {e}");
            }
            // Started at login: stay in the tray until opened.
            if std::env::args().any(|a| a == "--hidden")
                && let Some(w) = app.get_webview_window("main") {
                    let _ = w.hide();
                }
            Ok(())
        })
        .on_window_event(|w, e| {
            if let WindowEvent::CloseRequested { api, .. } = e
                && load_prefs(w.app_handle()).keep_running && w.app_handle().tray_by_id("movv").is_some() {
                    api.prevent_close();
                    let _ = w.hide();
                    let _ = w.emit("hidden-to-tray", ());
                }
        })
        .invoke_handler(tauri::generate_handler![
            status, init, unlock, unlock_touchid, set_touchid, lock, recovery_begin, recovery_save, recovery_export, recovery_cancel, recover, targets, copy_item, notices, mark_read, clear_notices, get_notice_prefs, set_notice_prefs, all_files, file_activity, copy_secret, delete_dir, delete_folder, home, dir, create_dir, add_files, add_folder, create_folder, export_file, get_settings, set_settings, create_text, read_text, save_text, keep_file, delete_file, share, unshare,
            devices, untrust, open_pairing, close_pairing, pair_start, pair_code, pair_cancel, audit, sync_now
        ])
        .run(tauri::generate_context!())
        .expect("error while running movv");
}
