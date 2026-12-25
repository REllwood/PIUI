use serde::Serialize;
use tauri::Emitter;

pub mod commands;
pub mod credentials;
pub mod diagnostics;
pub mod domain;
pub mod platform;
pub mod protocol;
pub mod security;
pub mod storage;
pub mod supervisor;

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct HostStatus {
    status: &'static str,
    architecture: &'static str,
    transport: &'static str,
    listener: bool,
}

#[tauri::command]
fn host_status() -> HostStatus {
    HostStatus {
        status: "ready",
        architecture: std::env::consts::ARCH,
        transport: "inherited-stdio",
        listener: false,
    }
}

pub fn run() {
    let app = tauri::Builder::default()
        .plugin(security::navigation::init())
        .plugin(tauri_plugin_notification::init())
        .on_page_load(|webview, payload| {
            // The window stays hidden until there is something in it, so nobody
            // sees an empty grey frame while the interface loads.
            if payload.event() == tauri::webview::PageLoadEvent::Finished {
                let _ = webview.window().show();
            }
        })
        .setup(|app| {
            use tauri::Manager;
            let paths = supervisor::SupervisorPaths::from_app(app.handle())
                .map_err(std::io::Error::other)?;
            let application_data_directory =
                app.path().app_data_dir().map_err(std::io::Error::other)?;
            let workspace_registry = domain::workspace::WorkspaceRegistry::remembering(
                application_data_directory.join("remembered-workspaces-v1.json"),
            );
            let storage = commands::application::AppStorageState::new(application_data_directory);
            if let Some(window) = app.get_webview_window("main") {
                // Matches `--canvas` in the theme files, so the first frame does
                // not flash a different colour.
                let system_is_dark = window
                    .theme()
                    .is_ok_and(|theme| theme == tauri::Theme::Dark);
                let canvas = if storage.prefers_dark(system_is_dark) {
                    tauri::window::Color(0x08, 0x0a, 0x09, 0xff)
                } else {
                    tauri::window::Color(0xf2, 0xf4, 0xef, 0xff)
                };
                let _ = window.set_background_color(Some(canvas));
            }
            app.manage(storage);
            app.manage(platform::attachments::AttachmentRegistry::default());
            platform::menu::install(app)?;
            let credential_proxy = credentials::CredentialProxy::default();
            app.manage(commands::bridge::BridgeState::with_parts(
                paths,
                credential_proxy.clone(),
                workspace_registry,
            ));
            app.manage(commands::credentials::CredentialSheetState::new(
                credential_proxy,
            ));
            Ok(())
        })
        .on_menu_event(|app, event| {
            let id = event.id().as_ref();
            if platform::menu::MENU_ROUTES
                .iter()
                .any(|route| route.id == id)
            {
                let _ = app.emit("piui://menu-command", id);
            }
        })
        .invoke_handler(tauri::generate_handler![
            host_status,
            commands::application::app_state_load,
            commands::application::app_state_save,
            commands::application::diagnostics_snapshot,
            commands::application::diagnostics_export,
            commands::platform::open_disclosed_external,
            commands::platform::attachment_select,
            commands::platform::attachment_remove,
            commands::platform::close_main_window,
            commands::platform::window_current_state,
            commands::platform::window_apply_state,
            commands::platform::notification_send,
            platform::menu::menu_set_enabled_state,
            commands::product::product_list_providers,
            commands::product::product_logout_provider,
            commands::product::product_create_session,
            commands::product::product_list_sessions,
            commands::product::product_resume_session,
            commands::product::product_fork_session,
            commands::product::product_rename_session,
            commands::product::product_inspect_session,
            commands::product::product_trash_session,
            commands::product::product_compact_session,
            commands::product::product_list_changes,
            commands::product::product_undo_change,
            commands::product::product_reveal_change,
            commands::product::product_list_settings,
            commands::product::product_list_resources,
            commands::product::product_set_resource_enabled,
            commands::product::product_install_package,
            commands::product::product_mutate_package,
            commands::product::product_save_setting,
            commands::product::product_preview_setting_reset,
            commands::product::product_queue_follow_up,
            commands::product::product_replace_follow_up_queue,
            commands::product::product_auth_start,
            commands::product::product_session_export,
            commands::product::product_turn_start,
            commands::product::product_turn_stop,
            commands::product::product_diagnostics,
            commands::bridge::sidecar_start,
            commands::bridge::sidecar_status,
            commands::bridge::sidecar_restart,
            commands::bridge::sidecar_stop,
            commands::bridge::bridge_send,
            commands::credentials::present_credential_sheet,
            commands::credentials::credential_import_inspect,
            commands::credentials::credential_import_selected,
            commands::approval::approval_pending,
            commands::approval::approval_snapshot,
            commands::approval::approval_submit,
            commands::approval::approval_submit_group,
            commands::workspace::workspace_select_directory,
            commands::workspace::workspace_open,
            commands::workspace::workspace_inspect,
            commands::workspace::workspace_open_untrusted,
            commands::workspace::workspace_authorise,
            commands::workspace::workspace_load_trusted,
            commands::workspace::workspace_revoke,
            commands::workspace::workspace_discover_files,
        ])
        .build(tauri::generate_context!())
        .expect("PIUI failed to build its native host");

    app.run(|app_handle, event| match event {
        tauri::RunEvent::ExitRequested { api, .. } => {
            if stop_managed_sidecar(app_handle).is_err() {
                api.prevent_exit();
            }
        }
        tauri::RunEvent::Exit => {
            if stop_managed_sidecar(app_handle).is_err() {
                eprintln!("PIUI could not complete native shutdown");
            }
        }
        tauri::RunEvent::WindowEvent {
            label,
            event: tauri::WindowEvent::CloseRequested { .. },
            ..
        } if label == "main" => {
            use tauri::Manager;
            if let (Some(window), Some(storage)) = (
                app_handle.get_webview_window("main"),
                app_handle.try_state::<commands::application::AppStorageState>(),
            ) && let Ok(record) = commands::platform::current_window_record(&window)
                && storage.persist_window(record).is_err()
            {
                eprintln!("PIUI could not persist the final window state");
            }
        }
        tauri::RunEvent::WindowEvent {
            event: tauri::WindowEvent::Destroyed,
            ..
        } => {
            use tauri::Manager;
            if should_stop_after_window_destroy(app_handle.webview_windows().len())
                && stop_managed_sidecar(app_handle).is_err()
                && restore_main_window(app_handle).is_err()
            {
                eprintln!("PIUI could not restore its main window");
            }
        }
        tauri::RunEvent::WindowEvent {
            label,
            event: tauri::WindowEvent::Resized(_),
            ..
        } if label == "main" => {
            use tauri::Manager;
            if let Some(window) = app_handle.get_webview_window("main")
                && let Ok(record) = commands::platform::current_window_record(&window)
            {
                let _ = app_handle.emit("piui://window-state", record);
            }
        }
        #[cfg(target_os = "macos")]
        tauri::RunEvent::Reopen { .. } if restore_main_window(app_handle).is_err() => {
            eprintln!("PIUI could not restore its main window");
        }
        _ => {}
    });
}

fn should_stop_after_window_destroy(remaining_windows: usize) -> bool {
    remaining_windows == 0
}

fn stop_managed_sidecar(app_handle: &tauri::AppHandle) -> Result<(), String> {
    use tauri::Manager;
    if let Some(state) = app_handle.try_state::<commands::bridge::BridgeState>() {
        commands::bridge::bridge_stop_transport(state.inner())?;
    }
    Ok(())
}

fn restore_main_window(app_handle: &tauri::AppHandle) -> Result<(), String> {
    use tauri::Manager;

    if let Some(window) = app_handle.get_webview_window("main") {
        window
            .show()
            .and_then(|()| window.set_focus())
            .map_err(|_| "main window restoration failed".to_string())?;
        return Ok(());
    }
    let config = app_handle
        .config()
        .app
        .windows
        .iter()
        .find(|config| config.label == "main")
        .cloned()
        .ok_or_else(|| "main window restoration failed".to_string())?;
    let window = tauri::WebviewWindowBuilder::from_config(app_handle, &config)
        .and_then(tauri::WebviewWindowBuilder::build)
        .map_err(|_| "main window restoration failed".to_string())?;
    window
        .show()
        .and_then(|()| window.set_focus())
        .map_err(|_| "main window restoration failed".to_string())
}

#[cfg(test)]
mod tests {
    use super::{host_status, should_stop_after_window_destroy};

    #[test]
    fn status_is_local_and_listener_free() {
        let status = host_status();
        assert_eq!(status.status, "ready");
        assert_eq!(status.transport, "inherited-stdio");
        assert!(!status.listener);
    }

    #[test]
    fn only_the_destroyed_final_window_stops_background_transport() {
        assert!(should_stop_after_window_destroy(0));
        assert!(!should_stop_after_window_destroy(1));
        assert!(!should_stop_after_window_destroy(2));
    }
}
