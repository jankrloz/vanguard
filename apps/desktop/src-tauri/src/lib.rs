mod daemon;
mod models;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent, Wry};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt as AutostartManagerExt};
use tauri_plugin_notification::NotificationExt;
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::models::{
    compute_notification_delta, format_status_header, format_tray_title, select_safe_and_cve_ids,
    Package, ScanResult, ScanSummary, SystemStatus, UpgradeRequest,
};

const TRAY_ID: &str = "vanguard-tray";

const MENU_OPEN_DASHBOARD: &str = "open_dashboard";
const MENU_SCAN_NOW: &str = "scan_now";
const MENU_UPGRADE_SAFE: &str = "upgrade_safe";
const MENU_DAEMON_TOGGLE: &str = "daemon_toggle";
const MENU_LAUNCH_AT_LOGIN: &str = "launch_at_login";
const MENU_QUIT: &str = "quit";

struct TrayHandles {
    status_item: MenuItem<Wry>,
    upgrade_item: MenuItem<Wry>,
    daemon_item: MenuItem<Wry>,
    autostart_item: CheckMenuItem<Wry>,
}

struct AppController {
    daemon_url: String,
    client: reqwest::Client,
    status_client: reqwest::Client,
    wake_notify: Arc<Notify>,
    fast_polls_until: Arc<Mutex<Option<Instant>>>,
    daemon_child_pid: Arc<Mutex<Option<u32>>>,
    cached_packages: Arc<Mutex<Vec<Package>>>,
    daemon_online: Arc<Mutex<bool>>,
}

#[tauri::command]
fn get_daemon_url(state: tauri::State<'_, AppController>) -> String {
    state.daemon_url.clone()
}

impl AppController {
    fn trigger_fast_poll(&self, window: Duration) {
        if let Ok(mut guard) = self.fast_polls_until.lock() {
            *guard = Some(Instant::now() + window);
        }
        self.wake_notify.notify_one();
    }
}

fn show_main_window(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn build_tray(app: &AppHandle) -> Result<TrayHandles, tauri::Error> {
    let status_item = MenuItem::with_id(app, "status_header", "Connecting to Daemon…", false, None::<&str>)?;
    let open_item = MenuItem::with_id(app, MENU_OPEN_DASHBOARD, "Open Dashboard", true, None::<&str>)?;
    let scan_item = MenuItem::with_id(app, MENU_SCAN_NOW, "Scan Now", true, None::<&str>)?;
    let upgrade_item = MenuItem::with_id(app, MENU_UPGRADE_SAFE, "Upgrade Safe & CVEs", false, None::<&str>)?;
    let daemon_item = MenuItem::with_id(app, MENU_DAEMON_TOGGLE, "Daemon: Start", true, None::<&str>)?;
    let autostart_enabled = app.autolaunch().is_enabled().unwrap_or(false);
    let autostart_item = CheckMenuItem::with_id(
        app,
        MENU_LAUNCH_AT_LOGIN,
        "Launch at Login",
        true,
        autostart_enabled,
        None::<&str>,
    )?;
    let quit_item = MenuItem::with_id(app, MENU_QUIT, "Quit Vanguard", true, None::<&str>)?;

    let sep1 = PredefinedMenuItem::separator(app)?;
    let sep2 = PredefinedMenuItem::separator(app)?;
    let sep3 = PredefinedMenuItem::separator(app)?;

    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &sep1,
            &open_item,
            &scan_item,
            &upgrade_item,
            &sep2,
            &daemon_item,
            &autostart_item,
            &sep3,
            &quit_item,
        ],
    )?;

    let tray_icon = Image::from_bytes(include_bytes!("../icons/tray-icon.png"))?;

    let builder = TrayIconBuilder::with_id(TRAY_ID)
        .menu(&menu)
        .show_menu_on_left_click(true)
        .tooltip("Vanguard — Vulnerability Shield")
        .on_menu_event(|app, event| {
            handle_menu_event(app, event.id().as_ref());
        });

    #[cfg(target_os = "macos")]
    let builder = builder.icon_templated(tray_icon);
    #[cfg(not(target_os = "macos"))]
    let builder = builder.icon(tray_icon);

    builder.build(app)?;

    Ok(TrayHandles {
        status_item,
        upgrade_item,
        daemon_item,
        autostart_item,
    })
}

fn handle_menu_event(app: &AppHandle, id: &str) {
    match id {
        MENU_OPEN_DASHBOARD => show_main_window(app),
        MENU_SCAN_NOW => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Some(handles) = app_handle.try_state::<TrayHandles>() {
                    let _ = handles.status_item.set_text("Scanning packages…");
                }
                let ctrl = app_handle.state::<AppController>();
                let daemon_url = ctrl.daemon_url.clone();
                let _ = ctrl
                    .client
                    .get(format!("{daemon_url}/api/outdated?refresh=true"))
                    .timeout(Duration::from_secs(180))
                    .send()
                    .await;
                ctrl.trigger_fast_poll(Duration::from_secs(10));
            });
        }
        MENU_UPGRADE_SAFE => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let ctrl = app_handle.state::<AppController>();
                let daemon_url = ctrl.daemon_url.clone();
                let mut pkgs = ctrl
                    .cached_packages
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();

                if pkgs.is_empty() {
                    if let Ok(resp) = ctrl
                        .client
                        .get(format!("{daemon_url}/api/outdated?cached=true"))
                        .send()
                        .await
                    {
                        if let Ok(scan) = resp.json::<ScanResult>().await {
                            pkgs = scan.packages;
                        }
                    }
                }

                let ids = select_safe_and_cve_ids(&pkgs);
                if ids.is_empty() {
                    return;
                }

                if let Some(handles) = app_handle.try_state::<TrayHandles>() {
                    let _ = handles
                        .status_item
                        .set_text(format!("Upgrading {} packages…", ids.len()));
                }

                let req = UpgradeRequest {
                    packages: ids.clone(),
                };
                match ctrl
                    .client
                    .post(format!("{daemon_url}/api/upgrade"))
                    .json(&req)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        let _ = app_handle
                            .notification()
                            .builder()
                            .title("Vanguard Upgrade Started")
                            .body(format!("Upgrading {} safe & security packages.", ids.len()))
                            .show();
                        ctrl.trigger_fast_poll(Duration::from_secs(90));
                    }
                    Ok(resp) => {
                        let _ = app_handle
                            .notification()
                            .builder()
                            .title("Vanguard Upgrade Failed")
                            .body(format!("Daemon returned status {}", resp.status()))
                            .show();
                        ctrl.trigger_fast_poll(Duration::from_secs(10));
                    }
                    Err(err) => {
                        let _ = app_handle
                            .notification()
                            .builder()
                            .title("Vanguard Daemon Unreachable")
                            .body(err.to_string())
                            .show();
                        ctrl.trigger_fast_poll(Duration::from_secs(10));
                    }
                }
            });
        }
        MENU_DAEMON_TOGGLE => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                let ctrl = app_handle.state::<AppController>();
                let online = ctrl.daemon_online.lock().map(|g| *g).unwrap_or(false);
                let child_pid = Arc::clone(&ctrl.daemon_child_pid);

                let result = tokio::task::spawn_blocking(move || {
                    if online {
                        daemon::stop_daemon(&child_pid)
                    } else {
                        daemon::start_daemon(&child_pid)
                    }
                })
                .await;

                if let Ok(Err(msg)) = result {
                    let _ = app_handle
                        .notification()
                        .builder()
                        .title("Vanguard Daemon")
                        .body(msg)
                        .show();
                }

                tokio::time::sleep(Duration::from_millis(600)).await;
                ctrl.trigger_fast_poll(Duration::from_secs(15));
            });
        }
        MENU_LAUNCH_AT_LOGIN => {
            let enabled = app.autolaunch().is_enabled().unwrap_or(false);
            let res = if enabled {
                app.autolaunch().disable()
            } else {
                app.autolaunch().enable()
            };
            let next_state = if res.is_ok() {
                app.autolaunch().is_enabled().unwrap_or(!enabled)
            } else {
                enabled
            };
            if let Some(handles) = app.try_state::<TrayHandles>() {
                let _ = handles.autostart_item.set_checked(next_state);
            }
        }
        MENU_QUIT => {
            app.exit(0);
        }
        _ => {}
    }
}

async fn probe_status(client: &reqwest::Client, daemon_url: &str) -> Option<SystemStatus> {
    let resp = client
        .get(format!("{daemon_url}/api/status"))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<SystemStatus>().await.ok()
}

async fn fetch_cached_outdated(client: &reqwest::Client, daemon_url: &str) -> Option<ScanResult> {
    let resp = client
        .get(format!("{daemon_url}/api/outdated?cached=true"))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<ScanResult>().await.ok()
}

fn update_tray_ui(
    app: &AppHandle,
    online: bool,
    has_scan: bool,
    summary: &ScanSummary,
    packages: &[Package],
) {
    let status_text = format_status_header(summary, online, has_scan);
    let tray_title = format_tray_title(
        summary.security_fix_count,
        summary.total_packages,
        online && has_scan,
    );
    let upgradeable_count = select_safe_and_cve_ids(packages).len();

    if let Some(tray) = app.tray_by_id(TRAY_ID) {
        let _ = tray.set_title(Some(tray_title.as_str()));
        let _ = tray.set_tooltip(Some(&format!("Vanguard — {status_text}")));
    }

    if let Some(handles) = app.try_state::<TrayHandles>() {
        let _ = handles.status_item.set_text(&status_text);
        if online && upgradeable_count > 0 {
            let _ = handles
                .upgrade_item
                .set_text(format!("Upgrade Safe & CVEs ({upgradeable_count})"));
            let _ = handles.upgrade_item.set_enabled(true);
        } else {
            let _ = handles.upgrade_item.set_text("Upgrade Safe & CVEs");
            let _ = handles.upgrade_item.set_enabled(false);
        }

        let daemon_label = if online {
            "Daemon: Stop"
        } else {
            "Daemon: Start"
        };
        let _ = handles.daemon_item.set_text(daemon_label);
    }
}

async fn run_daemon_poller(app: AppHandle) {
    let ctrl = app.state::<AppController>();
    let daemon_url = ctrl.daemon_url.clone();
    let status_client = ctrl.status_client.clone();
    let client = ctrl.client.clone();
    let wake_notify = Arc::clone(&ctrl.wake_notify);
    let fast_polls_until = Arc::clone(&ctrl.fast_polls_until);
    let daemon_child_pid = Arc::clone(&ctrl.daemon_child_pid);
    let cached_packages = Arc::clone(&ctrl.cached_packages);
    let daemon_online = Arc::clone(&ctrl.daemon_online);

    // Bootstrap daemon on startup if unreachable.
    if probe_status(&status_client, &daemon_url).await.is_none() {
        let child_pid = Arc::clone(&daemon_child_pid);
        let _ = tokio::task::spawn_blocking(move || daemon::start_daemon(&child_pid)).await;
        for _ in 0..8 {
            tokio::time::sleep(Duration::from_millis(500)).await;
            if probe_status(&status_client, &daemon_url).await.is_some() {
                break;
            }
        }
    }

    let mut seen_cves = HashSet::new();
    let mut seen_outdated = HashSet::new();
    let mut seeded = false;

    loop {
        let status_opt = probe_status(&status_client, &daemon_url).await;
        let online = status_opt.is_some();

        if let Ok(mut guard) = daemon_online.lock() {
            *guard = online;
        }

        if online {
            let status_has_scan = status_opt
                .as_ref()
                .and_then(|s| s.has_cached_scan)
                .unwrap_or(true);

            let scan_opt = fetch_cached_outdated(&client, &daemon_url).await;
            match scan_opt {
                Some(scan) => {
                    let has_scan = status_has_scan || !scan.packages.is_empty();
                    if let Ok(mut guard) = cached_packages.lock() {
                        *guard = scan.packages.clone();
                    }
                    update_tray_ui(&app, true, has_scan, &scan.summary, &scan.packages);

                    if let Some((title, body)) = compute_notification_delta(
                        &mut seen_cves,
                        &mut seen_outdated,
                        &mut seeded,
                        &scan.packages,
                        has_scan,
                    ) {
                        let _ = app.notification().builder().title(title).body(body).show();
                    }
                }
                None => {
                    let empty_summary = ScanSummary::default();
                    update_tray_ui(&app, true, false, &empty_summary, &[]);
                }
            }
        } else {
            if let Ok(mut guard) = cached_packages.lock() {
                guard.clear();
            }
            let empty_summary = ScanSummary::default();
            update_tray_ui(&app, false, false, &empty_summary, &[]);
        }

        let sleep_dur = {
            let is_fast = if let Ok(mut guard) = fast_polls_until.lock() {
                match *guard {
                    Some(deadline) if Instant::now() < deadline => true,
                    Some(_) => {
                        *guard = None;
                        false
                    }
                    None => false,
                }
            } else {
                false
            };
            if is_fast {
                Duration::from_secs(3)
            } else {
                Duration::from_secs(20)
            }
        };

        tokio::select! {
            _ = tokio::time::sleep(sleep_dur) => {}
            _ = wake_notify.notified() => {}
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(30))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let status_client = reqwest::Client::builder()
        .timeout(Duration::from_secs(2))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());

    let daemon_url = daemon::resolve_daemon_url();
    let controller = AppController {
        daemon_url: daemon_url.clone(),
        client,
        status_client,
        wake_notify: Arc::new(Notify::new()),
        fast_polls_until: Arc::new(Mutex::new(None)),
        daemon_child_pid: Arc::new(Mutex::new(None)),
        cached_packages: Arc::new(Mutex::new(Vec::new())),
        daemon_online: Arc::new(Mutex::new(false)),
    };

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            None,
        ))
        .manage(controller)
        .invoke_handler(tauri::generate_handler![get_daemon_url])
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .setup(move |app| {
            let init_script = format!(
                "window.__VANGUARD_DAEMON_URL__ = {};",
                serde_json::to_string(&daemon_url)
                    .unwrap_or_else(|_| "\"http://127.0.0.1:9099\"".to_string())
            );
            WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
                .title("Vanguard")
                .inner_size(1180.0, 780.0)
                .min_inner_size(900.0, 600.0)
                .visible(false)
                .initialization_script(&init_script)
                .build()?;

            let handles = build_tray(app.handle())?;
            app.manage(handles);

            let poller_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                run_daemon_poller(poller_handle).await;
            });

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building Vanguard Tauri application");

    app.run(|app_handle, event| {
        #[cfg(target_os = "macos")]
        if let RunEvent::Reopen {
            has_visible_windows,
            ..
        } = event
        {
            if !has_visible_windows {
                show_main_window(app_handle);
            }
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (app_handle, event);
    });
}
