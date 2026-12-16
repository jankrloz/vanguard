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

pub fn start_daemon(child_pid: &Arc<Mutex<Option<u32>>>) -> Result<(), String> {
    let bin = find_vanguard_binary()
        .ok_or_else(|| "vanguard binary not found in PATH or ~/.local/bin".to_string())?;

    // Try `vanguard daemon start` first (for LaunchAgent-managed daemon).
    if let Ok(output) = Command::new(&bin).args(["daemon", "start"]).output() {
        if output.status.success() {
            return Ok(());
        }
    }

    // Fallback: launch `vanguard -no-web -no-sudo` detached in background.
    let mut child = Command::new(&bin)
        .args(["-no-web", "-no-sudo"])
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

fn send_sigterm(pid: u32) {
    let _ = Command::new("/bin/kill")
        .args(["-TERM", &pid.to_string()])
        .status();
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
}
