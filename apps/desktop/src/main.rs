#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::{
    sync::Mutex,
    time::{SystemTime, UNIX_EPOCH},
};
use tauri::{Manager, State};
use tripath_core::{App, Snapshot, Status};
use zeroize::Zeroizing;

struct Backend(Mutex<App>);
type Reply = Result<Snapshot, String>;
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn run(
    state: State<Backend>,
    f: impl FnOnce(&mut App) -> Result<Snapshot, tripath_core::Error>,
) -> Reply {
    let mut app = state
        .0
        .lock()
        .map_err(|_| "Local state unavailable; restart the application")?;
    f(&mut app).map_err(|e| e.to_string())
}
#[tauri::command]
fn status(state: State<Backend>) -> Result<Status, String> {
    Ok(state
        .0
        .lock()
        .map_err(|_| "Local state unavailable")?
        .status())
}
#[tauri::command]
fn create_account(
    state: State<Backend>,
    passphrase: String,
    username: String,
    retention: u64,
    volunteer: bool,
) -> Reply {
    let passphrase = Zeroizing::new(passphrase);
    run(state, |app| {
        app.create(&passphrase, &username, retention, volunteer, now())
    })
}
#[tauri::command]
fn unlock(state: State<Backend>, passphrase: String) -> Reply {
    let passphrase = Zeroizing::new(passphrase);
    run(state, |app| app.unlock(&passphrase, now()))
}
#[tauri::command]
fn lock(state: State<Backend>) -> Result<(), String> {
    state
        .0
        .lock()
        .map_err(|_| "Local state unavailable")?
        .lock();
    Ok(())
}
#[tauri::command]
fn touch_session(state: State<Backend>) -> Result<(), String> {
    state
        .0
        .lock()
        .map_err(|_| "Local state unavailable")?
        .touch_session()
        .map_err(|e| e.to_string())
}
#[tauri::command]
fn snapshot(state: State<Backend>) -> Reply {
    run(state, |app| app.snapshot(now()))
}
#[tauri::command]
fn rename(state: State<Backend>, username: String) -> Reply {
    run(state, |app| app.rename(&username, now()))
}
#[tauri::command]
fn delete_name_history(state: State<Backend>, username: String) -> Reply {
    run(state, |app| app.delete_name_history(&username, now()))
}
#[tauri::command]
fn import_contact(state: State<Backend>, card: String) -> Reply {
    run(state, |app| app.import_contact(&card, now()))
}
#[tauri::command]
fn set_contact_blocked(state: State<Backend>, id: String, blocked: bool) -> Reply {
    run(state, |app| app.set_contact_blocked(&id, blocked, now()))
}
#[tauri::command]
fn remove_contact(state: State<Backend>, id: String) -> Reply {
    run(state, |app| app.remove_contact(&id, now()))
}
#[tauri::command]
fn save_draft(state: State<Backend>, id: String, text: String) -> Reply {
    run(state, |app| app.save_draft(&id, &text, now()))
}
#[tauri::command]
fn delete_draft(state: State<Backend>, id: String) -> Reply {
    run(state, |app| app.delete_draft(&id, now()))
}
#[tauri::command]
fn set_retention(state: State<Backend>, seconds: u64) -> Reply {
    run(state, |app| app.set_retention(seconds, now()))
}
#[tauri::command]
fn set_volunteer(state: State<Backend>, volunteer: bool) -> Reply {
    run(state, |app| app.set_volunteer(volunteer, now()))
}

fn main() {
    tauri::Builder::default()
        .plugin(tauri_plugin_single_instance::init(|app, _, _| {
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.set_focus();
            }
        }))
        .setup(|app| {
            let dir = app.path().app_data_dir()?;
            // Debug-only isolation for native UI tests; never compiled into release builds.
            #[cfg(debug_assertions)]
            let dir = std::env::var_os("TRIPATH_TEST_DATA_DIR")
                .map(std::path::PathBuf::from)
                .unwrap_or(dir);
            std::fs::create_dir_all(&dir)?;
            app.manage(Backend(Mutex::new(App::new(dir.join("vault.db")))));
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(std::time::Duration::from_secs(30));
                let state = handle.state::<Backend>();
                if let Ok(mut app) = state.0.lock() {
                    if app.status().unlocked && app.purge(now()).is_err() {
                        app.lock();
                    }
                };
            });
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            status,
            create_account,
            unlock,
            lock,
            touch_session,
            snapshot,
            rename,
            delete_name_history,
            import_contact,
            set_contact_blocked,
            remove_contact,
            save_draft,
            delete_draft,
            set_retention,
            set_volunteer
        ])
        .run(tauri::generate_context!())
        .expect("Unable to start Tri-Path");
}
