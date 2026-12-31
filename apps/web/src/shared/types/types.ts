export type ChangeType = "patch" | "minor" | "major" | "unknown";
export type FilterType = "all" | "security" | "safe" | "major" | "pinned" | "queued";
export type OperationType = "upgrade" | "clean" | "topgrade" | "doctor" | "audit" | null;

export interface Vulnerability {
  id: string;
  summary: string;
  severity: string;
  score?: number;
  source?: string;
  fixed_in?: string;
  is_mitigated?: boolean;
}

export interface Package {
  id: string;
  name: string;
  manager: string;
  current_version: string;
  latest_version: string;
  change_type: ChangeType;
  safe: boolean;
  pinned: boolean;
  selected: boolean;
  description?: string;
  source_url?: string;
  vulnerabilities?: Vulnerability[];
  has_vulnerability?: boolean;
  max_severity?: string;
}

export interface ScanSummary {
  total_packages: number;
  safe_count: number;
  major_count: number;
  pinned_count: number;
  security_fix_count: number;
  critical_count?: number;
  high_count?: number;
  medium_count?: number;
  low_count?: number;
}

export interface ScanResult {
  packages: Package[];
  summary: ScanSummary;
}

export interface UpgradeEvent {
  type:
    | "start"
    | "log"
    | "package_start"
    | "package_done"
    | "package_result"
    | "scan_complete"
    | "complete"
    | "error";
  package?: string;
  message: string;
  status?: "ok" | "failed" | "running";
}

export interface VanguardConfig {
  security: {
    min_severity: string;
    auto_select_cve: boolean;
  };
  packages: {
    pinned: string[];
    ignored_managers: string[];
  };
  daemon: {
    interval: string;
    port: number;
    notify_on_cves: boolean;
    notify_on_outdated: boolean;
  };
}

export interface SystemStatus {
  status: string;
  version?: string;
  sudo_active: boolean;
  touch_id_ready?: boolean;
  platform: string;
  timestamp: string;
  last_scan_at?: string;
  next_scan_at?: string;
  daemon_interval?: string;
  has_cached_scan?: boolean;
}

export interface HistoryEntry {
  timestamp: string;
  package_id: string;
  manager: string;
  from_version: string;
  to_version: string;
  status: "ok" | "failed";
  message?: string;
}
