// NEO x AI Windows — shell Tauri 2 Fase 1.
// UI 3 kolom (sidebar akun, layar tengah, panel token/log), akun
// Muse lewat spike-kanal, akun API/CLI Agent lewat neox-core.

mod commands;
mod core_adapter;

use commands::AppState;
use std::collections::HashMap;
use std::sync::Mutex;
use tauri::Manager;

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .setup(|app| {
            let data_dir = app
                .path()
                .app_data_dir()
                .expect("direktori data aplikasi tidak tersedia");
            std::fs::create_dir_all(&data_dir).ok();
            let profiles_dir = data_dir.join("profiles");
            std::fs::create_dir_all(&profiles_dir).ok();
            let (vault_handle, data) = core_adapter::open_vault(&data_dir);
            app.manage(AppState {
                vault_handle,
                data: Mutex::new(data),
                profiles_dir,
                channels: Mutex::new(HashMap::new()),
                pending: Mutex::new(HashMap::new()),
                approval_log: Mutex::new(Vec::new()),
                log_seen: Mutex::new(HashMap::new()),
            });

            // Mica ungu di Windows asli; di platform lain CSS memberi
            // gradien + blur yang sama (render periksa tetap sah).
            #[cfg(target_os = "windows")]
            {
                if let Some(win) = app.get_webview_window("main") {
                    let _ = win.set_effects(
                        tauri::window::EffectsBuilder::new()
                            .effect(tauri::window::Effect::Mica)
                            .build(),
                    );
                }
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            commands::get_state,
            commands::add_account,
            commands::remove_account,
            commands::set_favorite,
            commands::save_settings,
            commands::open_login_window,
            commands::capture_cookies,
            commands::send_chat,
            commands::decide_approval,
            commands::refresh_quota,
            commands::fetch_models,
            commands::account_models,
            commands::test_connection,
            commands::extract_doc,
            commands::sys_sample,
            commands::import_neox,
            commands::export_neox,
            commands::kanal_status,
            commands::kanal_vektor,
            commands::kanal_lokal
        ])
        .run(tauri::generate_context!())
        .expect("gagal menjalankan NEO x AI Windows");
}
