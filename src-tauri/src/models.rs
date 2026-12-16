use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Debug, Clone, Deserialize, Default)]
pub struct SystemStatus {
    #[serde(default)]
    pub has_cached_scan: Option<bool>,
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

/// Computes deduplicated notification (title, body) when new CVEs or newly outdated
/// packages appear compared to previously seen sets. Seeds on the first populated scan
/// so restarting the app does not re-notify existing backlog.
pub fn compute_notification_delta(
    seen_cves: &mut HashSet<String>,
    seen_outdated: &mut HashSet<String>,
    seeded: &mut bool,
    packages: &[Package],
    has_scan: bool,
) -> Option<(String, String)> {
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

    if !new_cve_pkgs.is_empty() {
        let preview = summarize_names(&new_cve_pkgs);
        let title = if new_cve_pkgs.len() == 1 {
            "Vanguard: New Vulnerability Detected".to_string()
        } else {
            format!(
                "Vanguard: {} Packages with New Vulnerabilities",
                new_cve_pkgs.len()
            )
        };
        return Some((title, format!("Affected: {preview}")));
    }

    if !new_outdated_pkgs.is_empty() {
        let preview = summarize_names(&new_outdated_pkgs);
        let title = if new_outdated_pkgs.len() == 1 {
            "Vanguard: 1 Package Update Available".to_string()
        } else {
            format!(
                "Vanguard: {} New Package Updates",
                new_outdated_pkgs.len()
            )
        };
        return Some((title, format!("Updates: {preview}")));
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
    fn notification_delta_seeds_once_and_dedups_subsequent_polls() {
        let mut seen_cves = HashSet::new();
        let mut seen_outdated = HashSet::new();
        let mut seeded = false;

        let initial = vec![sample_pkg("brew:foo", "minor", true, false, false)];
        assert!(
            compute_notification_delta(&mut seen_cves, &mut seen_outdated, &mut seeded, &initial, true)
                .is_none()
        );
        assert!(seeded);

        // Same scan again -> no duplicate alert
        assert!(
            compute_notification_delta(&mut seen_cves, &mut seen_outdated, &mut seeded, &initial, true)
                .is_none()
        );

        // New CVE appears -> notifies once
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
        );
        assert!(alert.is_some());
        assert!(alert.unwrap().0.contains("New Vulnerability"));

        // Poll again with same CVE -> no spam
        assert!(
            compute_notification_delta(&mut seen_cves, &mut seen_outdated, &mut seeded, &with_cve, true)
                .is_none()
        );
    }
}
