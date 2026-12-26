//! Poor man's OTP on a FIDO2 key - Tauri front end.
//!
//! Seeds never cross into the web view: the UI only ever receives labels and the
//! current codes, which are computed here in Rust.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod totp;
mod vault;

use serde::Serialize;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use tauri::State;
use totp::Account;
use zeroize::Zeroizing;

struct Session {
    keys: vault::Keys,
    pin: Zeroizing<String>,
    accounts: Vec<Account>,
    dirty: bool,
}

#[derive(Default)]
struct AppState(Mutex<Option<Session>>);

#[derive(Serialize)]
struct CodeView {
    label: String,
    code: String,
    remaining: u64,
    period: u64,
}

#[derive(Serialize)]
struct Snapshot {
    unlocked: bool,
    dirty: bool,
    accounts: Vec<CodeView>,
}

/// Error type the UI can display; `no_vault` lets it offer "Create vault".
#[derive(Serialize)]
struct UiError {
    message: String,
    no_vault: bool,
}

impl From<anyhow::Error> for UiError {
    fn from(e: anyhow::Error) -> Self {
        UiError { no_vault: vault::no_vault(&e), message: format!("{e:#}") }
    }
}

fn msg(s: &str) -> UiError {
    UiError { message: s.into(), no_vault: false }
}

type UiResult<T> = Result<T, UiError>;

fn snapshot(session: &Option<Session>) -> Snapshot {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    match session {
        None => Snapshot { unlocked: false, dirty: false, accounts: vec![] },
        Some(s) => Snapshot {
            unlocked: true,
            dirty: s.dirty,
            accounts: s
                .accounts
                .iter()
                .map(|a| {
                    let (code, remaining) = a.code(now);
                    CodeView { label: a.label.clone(), code, remaining, period: a.period }
                })
                .collect(),
        },
    }
}

/// Run a blocking key operation (it waits for a touch) off the async runtime.
async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> anyhow::Result<T> + Send + 'static,
) -> UiResult<T> {
    tauri::async_runtime::spawn_blocking(f)
        .await
        .map_err(|e| msg(&format!("worker failed: {e}")))?
        .map_err(UiError::from)
}

/// Debug builds only: POORMANS_DEMO=1 skips the security key so the UI can be tried.
fn demo_mode() -> bool {
    cfg!(debug_assertions) && std::env::var_os("POORMANS_DEMO").is_some()
}

#[tauri::command]
async fn create_vault(pin: String) -> UiResult<()> {
    let pin = Zeroizing::new(pin);
    blocking(move || vault::create(&pin)).await
}

#[tauri::command]
async fn unlock(pin: String, state: State<'_, AppState>) -> UiResult<Snapshot> {
    let pin = Zeroizing::new(pin);
    let p = pin.clone();
    let (keys, plain) = if demo_mode() {
        (vault::Keys::demo(), Zeroizing::new(Vec::new()))
    } else {
        blocking(move || vault::unlock(&p)).await?
    };
    let accounts = totp::parse_vault(&plain);
    let mut guard = state.0.lock().unwrap();
    *guard = Some(Session { keys, pin, accounts, dirty: false });
    Ok(snapshot(&guard))
}

#[tauri::command]
fn codes(state: State<'_, AppState>) -> Snapshot {
    snapshot(&state.0.lock().unwrap())
}

#[tauri::command]
fn add_account(label: String, secret: String, state: State<'_, AppState>) -> UiResult<Snapshot> {
    let secret = Zeroizing::new(secret);
    let mut guard = state.0.lock().unwrap();
    let s = guard.as_mut().ok_or_else(|| msg("vault is locked"))?;
    let acc = Account::parse(&label, &secret)?;
    if s.accounts.iter().any(|a| a.label == acc.label) {
        return Err(msg(&format!("an account named \"{}\" already exists", acc.label)));
    }
    s.accounts.push(acc);
    s.dirty = true;
    Ok(snapshot(&guard))
}

#[tauri::command]
fn remove_account(index: usize, state: State<'_, AppState>) -> UiResult<Snapshot> {
    let mut guard = state.0.lock().unwrap();
    let s = guard.as_mut().ok_or_else(|| msg("vault is locked"))?;
    if index >= s.accounts.len() {
        return Err(msg("no such account"));
    }
    s.accounts.remove(index);
    s.dirty = true;
    Ok(snapshot(&guard))
}

#[derive(Serialize)]
struct SaveResult {
    used: usize,
    capacity: usize,
}

#[tauri::command]
async fn save(state: State<'_, AppState>) -> UiResult<SaveResult> {
    let (keys, pin, plain) = {
        let guard = state.0.lock().unwrap();
        let s = guard.as_ref().ok_or_else(|| msg("vault is locked"))?;
        (s.keys.clone(), s.pin.clone(), totp::serialize_vault(&s.accounts))
    };
    let usage = if demo_mode() {
        vault::Usage { used: plain.len(), capacity: 1024 }
    } else {
        blocking(move || vault::save(&keys, &pin, &plain)).await?
    };
    if let Some(s) = state.0.lock().unwrap().as_mut() {
        s.dirty = false;
    }
    Ok(SaveResult { used: usage.used, capacity: usage.capacity })
}

#[tauri::command]
fn lock(state: State<'_, AppState>) {
    // Dropping the session zeroizes seeds, PIN and keys.
    *state.0.lock().unwrap() = None;
}

fn main() {
    tauri::Builder::default()
        .manage(AppState::default())
        .invoke_handler(tauri::generate_handler![
            create_vault,
            unlock,
            codes,
            add_account,
            remove_account,
            save,
            lock
        ])
        .run(tauri::generate_context!())
        .expect("error while running Poor man's OTP");
}
