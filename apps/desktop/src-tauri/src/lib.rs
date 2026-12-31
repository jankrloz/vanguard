mod daemon;
mod models;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tauri::image::Image;
use tauri::menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem, Submenu};
use tauri::tray::TrayIconBuilder;
use tauri::{AppHandle, Emitter, Manager, RunEvent, WebviewUrl, WebviewWindowBuilder, WindowEvent, Wry};
use tauri_plugin_autostart::{MacosLauncher, ManagerExt as AutostartManagerExt};
use tauri_plugin_notification::{Action, ActionType, NotificationExt};
use tokio::sync::Notify;
use tokio::time::Instant;

use crate::models::{
    compute_notification_delta, format_last_scan_line, format_status_header, format_tray_title,
    select_safe_and_cve_ids, AppConfig, DaemonConfig, NotificationContext, Package, ScanResult,
    ScanSummary, SystemStatus, UpgradeRequest,
};

const TRAY_ID: &str = "vanguard-tray";

const MENU_OPEN_DASHBOARD: &str = "open_dashboard";
const MENU_OPEN_SECURITY: &str = "open_security";
const MENU_OPEN_SAFE: &str = "open_safe";
const MENU_SCAN_NOW: &str = "scan_now";
const MENU_UPGRADE_SAFE: &str = "upgrade_safe";
const MENU_OPEN_HISTORY: &str = "open_history";
const MENU_OPEN_SETTINGS: &str = "open_settings";
const MENU_TEST_NOTIFICATION: &str = "test_notification";
const MENU_DAEMON_TOGGLE: &str = "daemon_toggle";
const MENU_DAEMON_RESTART: &str = "daemon_restart";
const MENU_DAEMON_LOGS: &str = "daemon_logs";
const MENU_LAUNCH_AT_LOGIN: &str = "launch_at_login";
const MENU_QUIT: &str = "quit";

const ACTION_TYPE_SECURITY: &str = "security_alert";
const ACTION_TYPE_UPDATES: &str = "updates_alert";
const ACTION_TYPE_UPGRADE_STATUS: &str = "upgrade_status";

struct TrayHandles {
    status_item: MenuItem<Wry>,
    last_scan_item: MenuItem<Wry>,
    security_item: MenuItem<Wry>,
    safe_item: MenuItem<Wry>,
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
    pending_navigation: Arc<Mutex<Option<String>>>,
}

#[tauri::command]
fn get_daemon_url(state: tauri::State<'_, AppController>) -> String {
    state.daemon_url.clone()
}

#[tauri::command]
fn take_pending_navigation(state: tauri::State<'_, AppController>) -> Option<String> {
    state
        .pending_navigation
        .lock()
        .ok()
        .and_then(|mut g| g.take())
}

#[tauri::command]
fn get_autostart_enabled(app: AppHandle) -> bool {
    app.autolaunch().is_enabled().unwrap_or(false)
}

#[tauri::command]
fn set_autostart_enabled(app: AppHandle, enabled: bool) -> Result<bool, String> {
    let res = if enabled {
        app.autolaunch().enable()
    } else {
        app.autolaunch().disable()
    };
    res.map_err(|e| format!("failed to update launch at login: {e}"))?;
    let next_state = app.autolaunch().is_enabled().unwrap_or(enabled);
    if let Some(handles) = app.try_state::<TrayHandles>() {
        let _ = handles.autostart_item.set_checked(next_state);
    }
    Ok(next_state)
}

#[tauri::command]
fn send_test_notification(app: AppHandle) {
    let ctrl = app.state::<AppController>();
    let cve_count = ctrl
        .cached_packages
        .lock()
        .map(|pkgs| pkgs.iter().filter(|p| !p.pinned && p.has_vulnerability).count())
        .unwrap_or(0);
    if cve_count > 0 {
        send_contextual_notification(
            &app,
            "Vanguard Test Alert",
            &format!("Click to open {cve_count} security alert(s) in Vanguard."),
            NotificationContext::Security,
            ACTION_TYPE_SECURITY,
        );
    } else {
        send_contextual_notification(
            &app,
            "Vanguard Test Notification",
            "Notifications are working. Click to open updates in Vanguard.",
            NotificationContext::Safe,
            ACTION_TYPE_UPDATES,
        );
    }
}

impl AppController {
    fn trigger_fast_poll(&self, window: Duration) {
        if let Ok(mut guard) = self.fast_polls_until.lock() {
            *guard = Some(Instant::now() + window);
        }
        self.wake_notify.notify_one();
    }
}

fn send_contextual_notification(
    app: &AppHandle,
    title: &str,
    body: &str,
    context: NotificationContext,
    action_type_id: &str,
) {
    let _ = app
        .notification()
        .builder()
        .title(title)
        .body(body)
        .action_type_id(action_type_id)
        .extra("context", serde_json::json!(context.as_str()))
        .show();
}

fn register_notification_handlers(app: &AppHandle) {
    let _ = app.notification().register_action_types(vec![
        ActionType::builder(ACTION_TYPE_SECURITY)
            .actions(vec![
                Action::builder("open_security", "View CVEs").build(),
                Action::builder("upgrade_safe", "Upgrade Safe & CVEs").build(),
            ])
            .build(),
        ActionType::builder(ACTION_TYPE_UPDATES)
            .actions(vec![
                Action::builder("open_safe", "View Updates").build(),
                Action::builder("upgrade_safe", "Upgrade Safe").build(),
            ])
            .build(),
        ActionType::builder(ACTION_TYPE_UPGRADE_STATUS)
            .actions(vec![Action::builder("open_history", "View History").build()])
            .build(),
    ]);

    let app_handle = app.clone();
    let _ = app.notification().on_action(move |performed| {
        let action_id = performed.action_id().to_string();
        let ctx_str = performed
            .notification()
            .and_then(|n| n.extra().get("context"))
            .and_then(|v| v.as_str())
            .unwrap_or("all")
            .to_string();

        let target = NotificationContext::from_str(&ctx_str);
        let handle = app_handle.clone();
        let _ = app_handle.run_on_main_thread(move || match action_id.as_str() {
            "upgrade_safe" => {
                let nav = if target == NotificationContext::Security {
                    NotificationContext::Security
                } else {
                    NotificationContext::Safe
                };
                open_dashboard_with_context(&handle, nav.as_str());
                trigger_upgrade_safe(handle);
            }
            "open_security" => open_dashboard_with_context(&handle, "security"),
            "open_safe" => open_dashboard_with_context(&handle, "safe"),
            "open_history" => open_dashboard_with_context(&handle, "history"),
            "open_settings" => open_dashboard_with_context(&handle, "settings"),
            _ => open_dashboard_with_context(&handle, target.as_str()),
        });
    });
}

fn open_dashboard_with_context(app: &AppHandle, raw_target: &str) {
    let target = NotificationContext::from_str(raw_target).as_str();
    let ctrl = app.state::<AppController>();
    let daemon_url = ctrl.daemon_url.clone();

    if let Ok(mut pending) = ctrl.pending_navigation.lock() {
        *pending = Some(target.to_string());
    }

    #[cfg(target_os = "macos")]
    let _ = app.set_activation_policy(tauri::ActivationPolicy::Regular);

    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
        let _ = window.emit("vanguard:navigate", target);
        return;
    }

    let url_json = serde_json::to_string(&daemon_url)
        .unwrap_or_else(|_| "\"http://127.0.0.1:9099\"".to_string());
    let nav_json = serde_json::to_string(target).unwrap_or_else(|_| "\"all\"".to_string());
    let init_script = format!(
        "window.__VANGUARD_DAEMON_URL__ = {url_json}; window.__VANGUARD_INITIAL_NAV__ = {nav_json};"
    );

    if let Ok(window) = WebviewWindowBuilder::new(app, "main", WebviewUrl::App("index.html".into()))
        .title("Vanguard")
        .inner_size(1180.0, 780.0)
        .min_inner_size(900.0, 600.0)
        .visible(true)
        .initialization_script(&init_script)
        .build()
    {
        let _ = window.set_focus();
    }
}

fn trigger_upgrade_safe(app: AppHandle) {
    tauri::async_runtime::spawn(async move {
        let ctrl = app.state::<AppController>();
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

        if let Some(handles) = app.try_state::<TrayHandles>() {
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
                send_contextual_notification(
                    &app,
                    "Vanguard Upgrade Started",
                    &format!("Upgrading {} safe & security packages.", ids.len()),
                    NotificationContext::History,
                    ACTION_TYPE_UPGRADE_STATUS,
                );
                ctrl.trigger_fast_poll(Duration::from_secs(90));
            }
            Ok(resp) => {
                send_contextual_notification(
                    &app,
                    "Vanguard Upgrade Failed",
                    &format!("Daemon returned status {}", resp.status()),
                    NotificationContext::History,
                    ACTION_TYPE_UPGRADE_STATUS,
                );
                ctrl.trigger_fast_poll(Duration::from_secs(10));
            }
            Err(err) => {
                send_contextual_notification(
                    &app,
                    "Vanguard Daemon Unreachable",
                    &err.to_string(),
                    NotificationContext::Settings,
                    ACTION_TYPE_UPGRADE_STATUS,
                );
                ctrl.trigger_fast_poll(Duration::from_secs(10));
            }
        }
    });
}

fn build_tray(app: &AppHandle) -> Result<TrayHandles, tauri::Error> {
    let status_item =
        MenuItem::with_id(app, "status_header", "Connecting to Daemon…", false, None::<&str>)?;
    let last_scan_item =
        MenuItem::with_id(app, "last_scan_header", "Last scan: pending", false, None::<&str>)?;

    let open_item = MenuItem::with_id(app, MENU_OPEN_DASHBOARD, "Open Dashboard", true, None::<&str>)?;
    let security_item =
        MenuItem::with_id(app, MENU_OPEN_SECURITY, "No Security Alerts", false, None::<&str>)?;
    let safe_item =
        MenuItem::with_id(app, MENU_OPEN_SAFE, "No Safe Updates", false, None::<&str>)?;

    let scan_item = MenuItem::with_id(app, MENU_SCAN_NOW, "Scan Now", true, None::<&str>)?;
    let upgrade_item =
        MenuItem::with_id(app, MENU_UPGRADE_SAFE, "Upgrade Safe & CVEs", false, None::<&str>)?;

    let history_item =
        MenuItem::with_id(app, MENU_OPEN_HISTORY, "Audit History…", true, None::<&str>)?;
    let settings_item =
        MenuItem::with_id(app, MENU_OPEN_SETTINGS, "Settings…", true, None::<&str>)?;
    let test_notify_item = MenuItem::with_id(
        app,
        MENU_TEST_NOTIFICATION,
        "Send Test Notification",
        true,
        None::<&str>,
    )?;

    let daemon_item =
        MenuItem::with_id(app, MENU_DAEMON_TOGGLE, "Start Daemon", true, None::<&str>)?;
    let daemon_restart_item =
        MenuItem::with_id(app, MENU_DAEMON_RESTART, "Restart Daemon", true, None::<&str>)?;
    let daemon_logs_item =
        MenuItem::with_id(app, MENU_DAEMON_LOGS, "Open Daemon Logs", true, None::<&str>)?;
    let daemon_submenu = Submenu::with_items(
        app,
        "Daemon",
        true,
        &[&daemon_item, &daemon_restart_item, &daemon_logs_item],
    )?;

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
    let sep4 = PredefinedMenuItem::separator(app)?;
    let sep5 = PredefinedMenuItem::separator(app)?;

    let menu = Menu::with_items(
        app,
        &[
            &status_item,
            &last_scan_item,
            &sep1,
            &open_item,
            &security_item,
            &safe_item,
            &sep2,
            &scan_item,
            &upgrade_item,
            &sep3,
            &history_item,
            &settings_item,
            &test_notify_item,
            &sep4,
            &daemon_submenu,
            &autostart_item,
            &sep5,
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
        last_scan_item,
        security_item,
        safe_item,
        upgrade_item,
        daemon_item,
        autostart_item,
    })
}

fn handle_menu_event(app: &AppHandle, id: &str) {
    match id {
        MENU_OPEN_DASHBOARD => open_dashboard_with_context(app, "all"),
        MENU_OPEN_SECURITY => open_dashboard_with_context(app, "security"),
        MENU_OPEN_SAFE => open_dashboard_with_context(app, "safe"),
        MENU_OPEN_HISTORY => open_dashboard_with_context(app, "history"),
        MENU_OPEN_SETTINGS => open_dashboard_with_context(app, "settings"),
        MENU_TEST_NOTIFICATION => send_test_notification(app.clone()),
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
        MENU_UPGRADE_SAFE => trigger_upgrade_safe(app.clone()),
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
                    send_contextual_notification(
                        &app_handle,
                        "Vanguard Daemon",
                        &msg,
                        NotificationContext::Settings,
                        ACTION_TYPE_UPGRADE_STATUS,
                    );
                }

                tokio::time::sleep(Duration::from_millis(600)).await;
                ctrl.trigger_fast_poll(Duration::from_secs(15));
            });
        }
        MENU_DAEMON_RESTART => {
            let app_handle = app.clone();
            tauri::async_runtime::spawn(async move {
                if let Some(handles) = app_handle.try_state::<TrayHandles>() {
                    let _ = handles.status_item.set_text("Restarting daemon…");
                }
                let ctrl = app_handle.state::<AppController>();
                let child_pid = Arc::clone(&ctrl.daemon_child_pid);
                let result =
                    tokio::task::spawn_blocking(move || daemon::restart_daemon(&child_pid)).await;
                if let Ok(Err(msg)) = result {
                    send_contextual_notification(
                        &app_handle,
                        "Vanguard Daemon Restart Failed",
                        &msg,
                        NotificationContext::Settings,
                        ACTION_TYPE_UPGRADE_STATUS,
                    );
                }
                tokio::time::sleep(Duration::from_millis(600)).await;
                ctrl.trigger_fast_poll(Duration::from_secs(15));
            });
        }
        MENU_DAEMON_LOGS => {
            let app_handle = app.clone();
            if let Err(msg) = daemon::open_daemon_logs() {
                send_contextual_notification(
                    &app_handle,
                    "Vanguard Daemon Logs",
                    &msg,
                    NotificationContext::Settings,
                    ACTION_TYPE_UPGRADE_STATUS,
                );
            }
        }
        MENU_LAUNCH_AT_LOGIN => {
            let enabled = app.autolaunch().is_enabled().unwrap_or(false);
            let _ = set_autostart_enabled(app.clone(), !enabled);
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

async fn fetch_daemon_config(client: &reqwest::Client, daemon_url: &str) -> Option<DaemonConfig> {
    let resp = client
        .get(format!("{daemon_url}/api/config"))
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    resp.json::<AppConfig>().await.ok().map(|c| c.daemon)
}

fn update_tray_ui(
    app: &AppHandle,
    online: bool,
    has_scan: bool,
    last_scan_at: Option<&str>,
    interval: Option<&str>,
    summary: &ScanSummary,
    packages: &[Package],
) {
    let status_text = format_status_header(summary, online, has_scan);
    let last_scan_text = format_last_scan_line(last_scan_at, interval, online, has_scan);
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
        let _ = handles.last_scan_item.set_text(&last_scan_text);

        if online && has_scan && summary.security_fix_count > 0 {
            let _ = handles
                .security_item
                .set_text(format!("View Security Alerts ({})", summary.security_fix_count));
            let _ = handles.security_item.set_enabled(true);
        } else {
            let _ = handles.security_item.set_text("No Security Alerts");
            let _ = handles.security_item.set_enabled(false);
        }

        if online && has_scan && summary.safe_count > 0 {
            let _ = handles
                .safe_item
                .set_text(format!("View Safe Updates ({})", summary.safe_count));
            let _ = handles.safe_item.set_enabled(true);
        } else {
            let _ = handles.safe_item.set_text("No Safe Updates");
            let _ = handles.safe_item.set_enabled(false);
        }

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
            "Stop Daemon"
        } else {
            "Start Daemon"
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

    let mut last_seen_scan_at: Option<String> = None;
    let mut last_summary = ScanSummary::default();
    let mut last_has_scan = false;
    let mut notify_on_cves = true;
    let mut notify_on_outdated = true;
    let mut poll_count: u64 = 0;

    loop {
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

        let status_opt = probe_status(&status_client, &daemon_url).await;
        let online = status_opt.is_some();

        if let Ok(mut guard) = daemon_online.lock() {
            *guard = online;
        }

        if online {
            let status = status_opt.unwrap_or_default();
            let status_has_scan = status.has_cached_scan.unwrap_or(true);
            let should_fetch_scan = is_fast
                || last_seen_scan_at != status.last_scan_at
                || last_has_scan != status_has_scan
                || last_seen_scan_at.is_none();

            if should_fetch_scan || poll_count % 3 == 0 {
                if let Some(dcfg) = fetch_daemon_config(&client, &daemon_url).await {
                    notify_on_cves = dcfg.notify_on_cves;
                    notify_on_outdated = dcfg.notify_on_outdated;
                }
            }

            if should_fetch_scan {
                if let Some(scan) = fetch_cached_outdated(&client, &daemon_url).await {
                    let has_scan = status_has_scan || !scan.packages.is_empty();
                    if let Ok(mut guard) = cached_packages.lock() {
                        *guard = scan.packages.clone();
                    }
                    last_seen_scan_at = status.last_scan_at.clone();
                    last_summary = scan.summary.clone();
                    last_has_scan = has_scan;

                    update_tray_ui(
                        &app,
                        true,
                        has_scan,
                        status.last_scan_at.as_deref(),
                        status.daemon_interval.as_deref(),
                        &scan.summary,
                        &scan.packages,
                    );

                    if let Some(alert) = compute_notification_delta(
                        &mut seen_cves,
                        &mut seen_outdated,
                        &mut seeded,
                        &scan.packages,
                        has_scan,
                        notify_on_cves,
                        notify_on_outdated,
                    ) {
                        send_contextual_notification(
                            &app,
                            &alert.title,
                            &alert.body,
                            alert.context,
                            alert.action_type_id,
                        );
                    }
                } else {
                    update_tray_ui(
                        &app,
                        true,
                        false,
                        status.last_scan_at.as_deref(),
                        status.daemon_interval.as_deref(),
                        &ScanSummary::default(),
                        &[],
                    );
                }
            } else {
                let cached = cached_packages
                    .lock()
                    .map(|g| g.clone())
                    .unwrap_or_default();
                update_tray_ui(
                    &app,
                    true,
                    last_has_scan,
                    status.last_scan_at.as_deref(),
                    status.daemon_interval.as_deref(),
                    &last_summary,
                    &cached,
                );
            }
        } else {
            last_seen_scan_at = None;
            last_has_scan = false;
            last_summary = ScanSummary::default();
            if let Ok(mut guard) = cached_packages.lock() {
                guard.clear();
            }
            update_tray_ui(&app, false, false, None, None, &last_summary, &[]);
        }

        poll_count = poll_count.wrapping_add(1);
        let sleep_dur = if is_fast {
            Duration::from_secs(3)
        } else {
            Duration::from_secs(30)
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
        daemon_url,
        client,
        status_client,
        wake_notify: Arc::new(Notify::new()),
        fast_polls_until: Arc::new(Mutex::new(None)),
        daemon_child_pid: Arc::new(Mutex::new(None)),
        cached_packages: Arc::new(Mutex::new(Vec::new())),
        daemon_online: Arc::new(Mutex::new(false)),
        pending_navigation: Arc::new(Mutex::new(None)),
    };

    let app = tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_autostart::init(
            MacosLauncher::LaunchAgent,
            None,
        ))
        .manage(controller)
        .invoke_handler(tauri::generate_handler![
            get_daemon_url,
            take_pending_navigation,
            get_autostart_enabled,
            set_autostart_enabled,
            send_test_notification,
        ])
        .on_window_event(|window, event| {
            if window.label() == "main" {
                if let WindowEvent::Destroyed = event {
                    #[cfg(target_os = "macos")]
                    let _ = window
                        .app_handle()
                        .set_activation_policy(tauri::ActivationPolicy::Accessory);
                }
            }
        })
        .setup(move |app| {
            #[cfg(target_os = "macos")]
            let _ = app.set_activation_policy(tauri::ActivationPolicy::Accessory);

            register_notification_handlers(app.handle());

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

    app.run(|app_handle, event| match event {
        RunEvent::ExitRequested { api, code, .. } => {
            // Keep menu bar agent alive when the dashboard window closes to release WebKit memory.
            if code.is_none() {
                api.prevent_exit();
            }
        }
        #[cfg(target_os = "macos")]
        RunEvent::Reopen {
            has_visible_windows,
            ..
        } => {
            if !has_visible_windows {
                open_dashboard_with_context(app_handle, "all");
            }
        }
        _ => {
            let _ = app_handle;
        }
    });
}
