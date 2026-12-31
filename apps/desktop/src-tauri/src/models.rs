use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SystemStatus {
    #[serde(default)]
    pub has_cached_scan: Option<bool>,
    #[serde(default)]
    pub last_scan_at: Option<String>,
    #[serde(default)]
    pub daemon_interval: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DaemonConfig {
    #[serde(default = "default_true")]
    pub notify_on_cves: bool,
    #[serde(default = "default_true")]
    pub notify_on_outdated: bool,
}

impl Default for DaemonConfig {
    fn default() -> Self {
        Self {
            notify_on_cves: true,
            notify_on_outdated: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct AppConfig {
    #[serde(default)]
    pub daemon: DaemonConfig,
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationContext {
    Security,
    Safe,
    History,
    Settings,
    All,
}

impl NotificationContext {
    pub fn as_str(&self) -> &'static str {
        match self {
            NotificationContext::Security => "security",
            NotificationContext::Safe => "safe",
            NotificationContext::History => "history",
            NotificationContext::Settings => "settings",
            NotificationContext::All => "all",
        }
    }

    pub fn from_str(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "security" => NotificationContext::Security,
            "safe" => NotificationContext::Safe,
            "history" => NotificationContext::History,
            "settings" => NotificationContext::Settings,
            _ => NotificationContext::All,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationAlert {
    pub title: String,
    pub body: String,
    pub context: NotificationContext,
    pub action_type_id: &'static str,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Vulnerability {
    #[serde(default)]
    pub id: String,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct Package {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub latest_version: String,
    #[serde(default)]
    pub change_type: String,
    #[serde(default)]
    pub safe: bool,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub has_vulnerability: bool,
    #[serde(default)]
    pub vulnerabilities: Vec<Vulnerability>,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ScanSummary {
    #[serde(default)]
    pub total_packages: usize,
    #[serde(default)]
    pub safe_count: usize,
    #[serde(default)]
    pub major_count: usize,
    #[serde(default)]
    pub security_fix_count: usize,
}

#[derive(Debug, Clone, Deserialize, Default)]
pub struct ScanResult {
    #[serde(default)]
    pub packages: Vec<Package>,
    #[serde(default)]
    pub summary: ScanSummary,
}

#[derive(Debug, Serialize)]
pub struct UpgradeRequest {
    pub packages: Vec<String>,
}

/// Returns package IDs eligible for one-click tray upgrade:
/// unpinned, non-major, and either safe or fixing a vulnerability.
pub fn select_safe_and_cve_ids(packages: &[Package]) -> Vec<String> {
    packages
        .iter()
        .filter(|p| !p.pinned && p.change_type != "major" && (p.safe || p.has_vulnerability))
        .map(|p| p.id.clone())
        .collect()
}

pub fn format_tray_title(cve_count: usize, outdated_count: usize, online: bool) -> String {
    if !online {
        return String::new();
    }
    if cve_count > 0 {
        format!(" ⚠ {cve_count}")
    } else if outdated_count > 0 {
        format!(" {outdated_count}")
    } else {
        String::new()
    }
}

pub fn format_status_header(summary: &ScanSummary, online: bool, has_scan: bool) -> String {
    if !online {
        return "Daemon Offline".to_string();
    }
    if !has_scan {
        return "Daemon Online · Scanning…".to_string();
    }
    if summary.total_packages == 0 {
        return "All Packages Up to Date".to_string();
    }

    let mut parts = Vec::new();
    if summary.security_fix_count > 0 {
        let label = if summary.security_fix_count == 1 {
            "CVE"
        } else {
            "CVEs"
        };
        parts.push(format!("{} {label}", summary.security_fix_count));
    }
    if summary.safe_count > 0 {
        parts.push(format!("{} Safe", summary.safe_count));
    }
    if summary.major_count > 0 {
        parts.push(format!("{} Major", summary.major_count));
    }
    if parts.is_empty() {
        format!("{} Outdated", summary.total_packages)
    } else {
        parts.join(" · ")
    }
}

pub fn format_last_scan_line(
    last_scan_at: Option<&str>,
    interval: Option<&str>,
    online: bool,
    has_scan: bool,
) -> String {
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0);
    format_last_scan_line_at(last_scan_at, interval, online, has_scan, now_secs)
}

fn format_last_scan_line_at(
    last_scan_at: Option<&str>,
    interval: Option<&str>,
    online: bool,
    has_scan: bool,
    now_secs: i64,
) -> String {
    if !online {
        return "Last scan: daemon offline".to_string();
    }
    let interval_suffix = interval
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| format!(" · Every {s}"))
        .unwrap_or_default();

    if !has_scan {
        return format!("Last scan: pending{interval_suffix}");
    }

    let Some(raw) = last_scan_at.map(str::trim).filter(|s| !s.is_empty()) else {
        return format!("Last scan: unknown{interval_suffix}");
    };

    let Some(scan_secs) = parse_rfc3339_utc_secs(raw) else {
        return format!("Last scan: {raw}{interval_suffix}");
    };

    let age = (now_secs - scan_secs).max(0);
    let rel = if age < 60 {
        "just now".to_string()
    } else if age < 3600 {
        format!("{}m ago", age / 60)
    } else if age < 86400 {
        format!("{}h ago", age / 3600)
    } else {
        format!("{}d ago", age / 86400)
    };
    format!("Last scan: {rel}{interval_suffix}")
}

/// Parses an RFC3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or with fractional seconds/offset)
/// into Unix epoch seconds without pulling in an external datetime crate.
fn parse_rfc3339_utc_secs(s: &str) -> Option<i64> {
    if s.len() < 19 {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes[4] != b'-' || bytes[7] != b'-' || (bytes[10] != b'T' && bytes[10] != b't' && bytes[10] != b' ') {
        return None;
    }
    if bytes[13] != b':' || bytes[16] != b':' {
        return None;
    }

    let year: i64 = s[0..4].parse().ok()?;
    let month: u32 = s[5..7].parse().ok()?;
    let day: u32 = s[8..10].parse().ok()?;
    let hour: i64 = s[11..13].parse().ok()?;
    let min: i64 = s[14..16].parse().ok()?;
    let sec: i64 = s[17..19].parse().ok()?;

    if !(1..=12).contains(&month) || !(1..=31).contains(&day) || hour > 23 || min > 59 || sec > 60 {
        return None;
    }

    let days = days_from_civil(year, month, day);
    let mut epoch = days * 86_400 + hour * 3_600 + min * 60 + sec;

    let mut rest = &s[19..];
    if rest.starts_with('.') {
        let end = rest[1..]
            .find(|c: char| !c.is_ascii_digit())
            .map(|idx| idx + 1)
            .unwrap_or(rest.len());
        rest = &rest[end..];
    }

    if rest.starts_with('+') || rest.starts_with('-') {
        let sign: i64 = if rest.starts_with('+') { -1 } else { 1 };
        if rest.len() >= 6 && rest.as_bytes()[3] == b':' {
            let oh: i64 = rest[1..3].parse().ok()?;
            let om: i64 = rest[4..6].parse().ok()?;
            epoch += sign * (oh * 3_600 + om * 60);
        }
    }

    Some(epoch)
}

/// Howard Hinnant's civil-to-days algorithm (days since 1970-01-01).
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let m = m as i64;
    let d = d as i64;
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

/// Computes deduplicated notification alert when new CVEs or newly outdated
/// packages appear compared to previously seen sets. Seeds on the first populated scan
/// so restarting the app does not re-notify existing backlog. Always records seen keys
/// even when notifications are disabled so re-enabling does not spam stale items.
pub fn compute_notification_delta(
    seen_cves: &mut HashSet<String>,
    seen_outdated: &mut HashSet<String>,
    seeded: &mut bool,
    packages: &[Package],
    has_scan: bool,
    notify_on_cves: bool,
    notify_on_outdated: bool,
) -> Option<NotificationAlert> {
    if !has_scan {
        return None;
    }

    let mut current_cves = HashSet::new();
    let mut current_outdated = HashSet::new();

    for pkg in packages {
        if pkg.pinned {
            continue;
        }
        let outdated_key = format!("{}@{}", pkg.id, pkg.latest_version);
        current_outdated.insert(outdated_key);

        if pkg.has_vulnerability {
            if pkg.vulnerabilities.is_empty() {
                current_cves.insert(format!("{}:vuln", pkg.id));
            } else {
                for vuln in &pkg.vulnerabilities {
                    current_cves.insert(format!("{}:{}", pkg.id, vuln.id));
                }
            }
        }
    }

    if !*seeded {
        *seen_cves = current_cves;
        *seen_outdated = current_outdated;
        *seeded = true;
        return None;
    }

    let new_cve_pkgs: Vec<&str> = packages
        .iter()
        .filter(|pkg| {
            !pkg.pinned
                && pkg.has_vulnerability
                && if pkg.vulnerabilities.is_empty() {
                    !seen_cves.contains(&format!("{}:vuln", pkg.id))
                } else {
                    pkg.vulnerabilities
                        .iter()
                        .any(|v| !seen_cves.contains(&format!("{}:{}", pkg.id, v.id)))
                }
        })
        .map(|p| p.name.as_str())
        .collect();

    let new_outdated_pkgs: Vec<&str> = packages
        .iter()
        .filter(|pkg| {
            !pkg.pinned && !seen_outdated.contains(&format!("{}@{}", pkg.id, pkg.latest_version))
        })
        .map(|p| p.name.as_str())
        .collect();

    for key in current_cves {
        seen_cves.insert(key);
    }
    for key in current_outdated {
        seen_outdated.insert(key);
    }

    if notify_on_cves && !new_cve_pkgs.is_empty() {
        let preview = summarize_names(&new_cve_pkgs);
        let title = if new_cve_pkgs.len() == 1 {
            "Vanguard: New Vulnerability Detected".to_string()
        } else {
            format!(
                "Vanguard: {} Packages with New Vulnerabilities",
                new_cve_pkgs.len()
            )
        };
        return Some(NotificationAlert {
            title,
            body: format!("Affected: {preview}"),
            context: NotificationContext::Security,
            action_type_id: "security_alert",
        });
    }

    if notify_on_outdated && !new_outdated_pkgs.is_empty() {
        let preview = summarize_names(&new_outdated_pkgs);
        let title = if new_outdated_pkgs.len() == 1 {
            "Vanguard: 1 Package Update Available".to_string()
        } else {
            format!(
                "Vanguard: {} New Package Updates",
                new_outdated_pkgs.len()
            )
        };
        return Some(NotificationAlert {
            title,
            body: format!("Updates: {preview}"),
            context: NotificationContext::Safe,
            action_type_id: "updates_alert",
        });
    }

    None
}

fn summarize_names(names: &[&str]) -> String {
    if names.len() <= 3 {
        names.join(", ")
    } else {
        format!("{}, +{} more", names[..3].join(", "), names.len() - 3)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_pkg(id: &str, change_type: &str, safe: bool, pinned: bool, has_vuln: bool) -> Package {
        Package {
            id: id.to_string(),
            name: id.to_string(),
            latest_version: "1.1.0".to_string(),
            change_type: change_type.to_string(),
            safe,
            pinned,
            has_vulnerability: has_vuln,
            vulnerabilities: if has_vuln {
                vec![Vulnerability {
                    id: "CVE-2026-0001".to_string(),
                }]
            } else {
                vec![]
            },
        }
    }

    #[test]
    fn notification_context_round_trip() {
        assert_eq!(NotificationContext::from_str("security"), NotificationContext::Security);
        assert_eq!(NotificationContext::from_str("SAFE"), NotificationContext::Safe);
        assert_eq!(NotificationContext::from_str("history"), NotificationContext::History);
        assert_eq!(NotificationContext::from_str("settings"), NotificationContext::Settings);
        assert_eq!(NotificationContext::from_str("unknown"), NotificationContext::All);
        assert_eq!(NotificationContext::Security.as_str(), "security");
    }

    #[test]
    fn tray_title_formats_cve_routine_and_clean_states() {
        assert_eq!(format_tray_title(2, 10, true), " ⚠ 2");
        assert_eq!(format_tray_title(0, 7, true), " 7");
        assert_eq!(format_tray_title(0, 0, true), "");
        assert_eq!(format_tray_title(2, 10, false), "");
    }

    #[test]
    fn status_header_formats_summary() {
        let summary = ScanSummary {
            total_packages: 17,
            safe_count: 12,
            major_count: 3,
            security_fix_count: 2,
        };
        assert_eq!(
            format_status_header(&summary, true, true),
            "2 CVEs · 12 Safe · 3 Major"
        );
        assert_eq!(format_status_header(&summary, false, true), "Daemon Offline");
        assert_eq!(
            format_status_header(&ScanSummary::default(), true, true),
            "All Packages Up to Date"
        );
    }

    #[test]
    fn format_last_scan_line_relative_times() {
        let base = parse_rfc3339_utc_secs("2026-12-31T12:00:00Z").expect("valid rfc3339");
        assert_eq!(
            format_last_scan_line_at(Some("2026-12-31T11:59:40Z"), Some("1h"), true, true, base),
            "Last scan: just now · Every 1h"
        );
        assert_eq!(
            format_last_scan_line_at(Some("2026-12-31T11:48:00Z"), Some("1h"), true, true, base),
            "Last scan: 12m ago · Every 1h"
        );
        assert_eq!(
            format_last_scan_line_at(Some("2026-12-31T10:00:00Z"), None, true, true, base),
            "Last scan: 2h ago"
        );
        assert_eq!(
            format_last_scan_line_at(None, Some("1h"), true, false, base),
            "Last scan: pending · Every 1h"
        );
        assert_eq!(
            format_last_scan_line_at(Some("2026-12-31T11:48:00Z"), Some("1h"), false, true, base),
            "Last scan: daemon offline"
        );
    }

    #[test]
    fn select_safe_and_cve_excludes_major_and_pinned() {
        let pkgs = vec![
            sample_pkg("brew:safe-one", "minor", true, false, false),
            sample_pkg("brew:cve-minor", "minor", false, false, true),
            sample_pkg("brew:cve-major", "major", false, false, true),
            sample_pkg("brew:major-only", "major", false, false, false),
            sample_pkg("brew:pinned-safe", "patch", true, true, false),
        ];
        assert_eq!(
            select_safe_and_cve_ids(&pkgs),
            vec!["brew:safe-one".to_string(), "brew:cve-minor".to_string()]
        );
    }

    #[test]
    fn notification_delta_seeds_once_and_respects_prefs_and_context() {
        let mut seen_cves = HashSet::new();
        let mut seen_outdated = HashSet::new();
        let mut seeded = false;

        let initial = vec![sample_pkg("brew:foo", "minor", true, false, false)];
        assert!(compute_notification_delta(
            &mut seen_cves,
            &mut seen_outdated,
            &mut seeded,
            &initial,
            true,
            true,
            true,
        )
        .is_none());
        assert!(seeded);

        // Same scan again -> no duplicate alert
        assert!(compute_notification_delta(
            &mut seen_cves,
            &mut seen_outdated,
            &mut seeded,
            &initial,
            true,
            true,
            true,
        )
        .is_none());

        // New CVE appears with notify_on_cves=true -> Security alert
        let with_cve = vec![
            sample_pkg("brew:foo", "minor", true, false, false),
            sample_pkg("npm:bar", "patch", true, false, true),
        ];
        let alert = compute_notification_delta(
            &mut seen_cves,
            &mut seen_outdated,
            &mut seeded,
            &with_cve,
            true,
            true,
            true,
        )
        .expect("expected CVE alert");
        assert!(alert.title.contains("New Vulnerability"));
        assert_eq!(alert.context, NotificationContext::Security);
        assert_eq!(alert.action_type_id, "security_alert");

        // Poll again with same CVE -> no spam
        assert!(compute_notification_delta(
            &mut seen_cves,
            &mut seen_outdated,
            &mut seeded,
            &with_cve,
            true,
            true,
            true,
        )
        .is_none());

        // Routine update while notify_on_outdated=false -> suppressed, yet recorded
        let with_routine = vec![
            sample_pkg("brew:foo", "minor", true, false, false),
            sample_pkg("npm:bar", "patch", true, false, true),
            sample_pkg("brew:baz", "patch", true, false, false),
        ];
        assert!(compute_notification_delta(
            &mut seen_cves,
            &mut seen_outdated,
            &mut seeded,
            &with_routine,
            true,
            true,
            false,
        )
        .is_none());
        // Re-enabling notify_on_outdated does not retroactively fire brew:baz
        assert!(compute_notification_delta(
            &mut seen_cves,
            &mut seen_outdated,
            &mut seeded,
            &with_routine,
            true,
            true,
            true,
        )
        .is_none());
    }
}
