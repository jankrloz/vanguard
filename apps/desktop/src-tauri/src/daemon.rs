use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

const FALLBACK_CANDIDATES: &[&str] = &[
    "/opt/homebrew/bin/vanguard",
    "/usr/local/bin/vanguard",
];

pub fn find_vanguard_binary() -> Option<PathBuf> {
    if let Some(path_env) = env::var_os("PATH") {
        for dir in env::split_paths(&path_env) {
            let candidate = dir.join("vanguard");
            if is_executable(&candidate) {
                return Some(candidate);
            }
        }
    }

    if let Some(home) = env::var_os("HOME") {
        let local_bin = PathBuf::from(home).join(".local/bin/vanguard");
        if is_executable(&local_bin) {
            return Some(local_bin);
        }
    }

    for candidate in FALLBACK_CANDIDATES {
        let p = Path::new(candidate);
        if is_executable(p) {
            return Some(p.to_path_buf());
        }
    }

    None
}

fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            return meta.permissions().mode() & 0o111 != 0;
        }
        false
    }
    #[cfg(not(unix))]
    {
        true
    }
}

const FALLBACK_DAEMON_ARGS: &[&str] = &["daemon", "run"];

pub fn start_daemon(child_pid: &Arc<Mutex<Option<u32>>>) -> Result<(), String> {
    let bin = find_vanguard_binary()
        .ok_or_else(|| "vanguard binary not found in PATH or ~/.local/bin".to_string())?;
    start_daemon_with_bin(&bin, child_pid)
}

fn start_daemon_with_bin(bin: &Path, child_pid: &Arc<Mutex<Option<u32>>>) -> Result<(), String> {
    // Try `vanguard daemon start` first (for LaunchAgent-managed daemon).
    if let Ok(output) = Command::new(bin).args(["daemon", "start"]).output() {
        if output.status.success() {
            return Ok(());
        }
    }

    // Fallback: launch `vanguard daemon run` detached in background.
    let mut child = Command::new(bin)
        .args(FALLBACK_DAEMON_ARGS)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("failed to spawn vanguard: {e}"))?;

    let pid = child.id();
    if let Ok(mut guard) = child_pid.lock() {
        *guard = Some(pid);
    }

    // Reap child in background so it never becomes a zombie if it exits.
    let pid_slot = Arc::clone(child_pid);
    std::thread::spawn(move || {
        let _ = child.wait();
        if let Ok(mut guard) = pid_slot.lock() {
            if *guard == Some(pid) {
                *guard = None;
            }
        }
    });

    Ok(())
}

pub fn stop_daemon(child_pid: &Arc<Mutex<Option<u32>>>) -> Result<(), String> {
    let mut stopped_via_cli = false;
    if let Some(bin) = find_vanguard_binary() {
        if let Ok(output) = Command::new(&bin).args(["daemon", "stop"]).output() {
            if output.status.success() {
                stopped_via_cli = true;
            }
        }
    }

    let tracked_pid = child_pid
        .lock()
        .ok()
        .and_then(|mut g| g.take());

    if let Some(pid) = tracked_pid {
        send_sigterm(pid);
        return Ok(());
    }

    if let Some(state_pid) = read_daemon_state_pid() {
        send_sigterm(state_pid);
        return Ok(());
    }

    if stopped_via_cli {
        Ok(())
    } else {
        Err("No managed daemon process found to stop".to_string())
    }
}

pub fn restart_daemon(child_pid: &Arc<Mutex<Option<u32>>>) -> Result<(), String> {
    if let Some(bin) = find_vanguard_binary() {
        if let Ok(output) = Command::new(&bin).args(["daemon", "restart"]).output() {
            if output.status.success() {
                return Ok(());
            }
        }
    }
    let _ = stop_daemon(child_pid);
    std::thread::sleep(std::time::Duration::from_millis(400));
    start_daemon(child_pid)
}

pub fn daemon_log_path() -> Option<PathBuf> {
    if let Some(dir) = env::var_os("VANGUARD_LOG_DIR").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(dir).join("daemon.out.log"));
    }
    let home = env::var_os("HOME")?;
    Some(PathBuf::from(home).join("Library/Logs/vanguard/daemon.out.log"))
}

pub fn open_daemon_logs() -> Result<(), String> {
    let path = daemon_log_path().ok_or_else(|| "Unable to locate daemon log directory".to_string())?;
    if !path.exists() {
        return Err(format!("Daemon log file not found at {}", path.display()));
    }
    #[cfg(target_os = "macos")]
    let status = Command::new("open").arg(&path).status();
    #[cfg(not(target_os = "macos"))]
    let status = Command::new("xdg-open").arg(&path).status();

    match status {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(format!("Failed to open logs (exit status {s})")),
        Err(e) => Err(format!("Failed to open logs: {e}")),
    }
}

fn send_sigterm(pid: u32) {
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .status();
}

const DEFAULT_DAEMON_PORT: u16 = 9099;

pub fn resolve_daemon_url() -> String {
    let port = resolve_daemon_port(
        env::var("VANGUARD_DAEMON_PORT").ok().as_deref(),
        read_config_toml().as_deref(),
    );
    format!("http://127.0.0.1:{port}")
}

fn read_config_toml() -> Option<String> {
    let config_dir = env::var_os("VANGUARD_CONFIG_DIR")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config/vanguard")))?;
    fs::read_to_string(config_dir.join("config.toml")).ok()
}

fn resolve_daemon_port(env_port: Option<&str>, config_toml: Option<&str>) -> u16 {
    if let Some(raw) = env_port {
        if let Ok(p) = raw.trim().parse::<u16>() {
            if p > 0 {
                return p;
            }
        }
    }
    if let Some(toml_str) = config_toml {
        if let Some(p) = parse_daemon_port_from_toml(toml_str) {
            return p;
        }
    }
    DEFAULT_DAEMON_PORT
}

fn parse_daemon_port_from_toml(toml_str: &str) -> Option<u16> {
    let mut in_daemon = false;
    for raw_line in toml_str.lines() {
        let line = raw_line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            in_daemon = line[1..line.len() - 1].trim() == "daemon";
            continue;
        }
        if in_daemon {
            if let Some((key, val)) = line.split_once('=') {
                if key.trim() == "port" {
                    let cleaned = val.trim().trim_matches('"').trim_matches('\'');
                    if let Ok(p) = cleaned.parse::<u16>() {
                        if p > 0 {
                            return Some(p);
                        }
                    }
                }
            }
        }
    }
    None
}

fn read_daemon_state_pid() -> Option<u32> {
    let state_dir = env::var_os("VANGUARD_STATE_DIR")
        .map(PathBuf::from)
        .or_else(|| {
            env::var_os("HOME").map(|h| PathBuf::from(h).join(".local/state/vanguard"))
        })?;

    let state_file = state_dir.join("daemon_state.json");
    let raw = fs::read_to_string(state_file).ok()?;
    let val: serde_json::Value = serde_json::from_str(&raw).ok()?;
    val.get("pid").and_then(|v| v.as_u64()).map(|p| p as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn find_binary_does_not_panic() {
        let _ = find_vanguard_binary();
    }

    #[test]
    fn resolve_daemon_port_precedence() {
        let cfg = r#"
[security]
  min_severity = "HIGH"

[daemon]
  interval = "30m"
  port = 9123 # custom port
"#;
        assert_eq!(resolve_daemon_port(Some("9555"), Some(cfg)), 9555);
        assert_eq!(resolve_daemon_port(Some("invalid"), Some(cfg)), 9123);
        assert_eq!(resolve_daemon_port(None, Some(cfg)), 9123);
        assert_eq!(
            resolve_daemon_port(None, Some("[security]\nport = 8888\n")),
            DEFAULT_DAEMON_PORT
        );
        assert_eq!(resolve_daemon_port(None, None), DEFAULT_DAEMON_PORT);
    }

    #[cfg(unix)]
    #[test]
    fn fallback_spawns_daemon_run() {
        use std::os::unix::fs::PermissionsExt;

        assert_eq!(FALLBACK_DAEMON_ARGS, &["daemon", "run"]);

        let test_dir =
            env::temp_dir().join(format!("vanguard-daemon-test-{}", std::process::id()));
        fs::create_dir_all(&test_dir).expect("create temp test dir");
        let args_log = test_dir.join("args.log");
        let stub_bin = test_dir.join("vanguard");

        let script = format!(
            "#!/bin/sh\nif [ \"$1\" = \"daemon\" ] && [ \"$2\" = \"start\" ]; then\n  exit 1\nfi\nprintf '%s' \"$*\" > \"{}\"\n",
            args_log.display()
        );
        fs::write(&stub_bin, script).expect("write stub binary");
        fs::set_permissions(&stub_bin, fs::Permissions::from_mode(0o755))
            .expect("chmod stub binary");

        let child_pid = Arc::new(Mutex::new(None));
        let res = start_daemon_with_bin(&stub_bin, &child_pid);
        assert!(res.is_ok(), "start_daemon_with_bin failed: {res:?}");

        let mut recorded = String::new();
        for _ in 0..50 {
            if let Ok(content) = fs::read_to_string(&args_log) {
                if !content.is_empty() {
                    recorded = content;
                    break;
                }
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }

        let _ = fs::remove_dir_all(&test_dir);
        assert_eq!(recorded, "daemon run");
    }
}
