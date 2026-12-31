import { useState, useEffect, type FC, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { X, Settings, Loader2, ShieldAlert, Plus, Bell, Pin, Clock, Monitor } from "lucide-react";
import { fetchConfig, updateConfig } from "@/shared/api/api";

interface SettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSaved: (needsRescan: boolean) => void;
}

const SEVERITY_OPTIONS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;
const INTERVAL_PRESETS = ["15m", "30m", "1h", "2h", "6h"] as const;

function isTauriRuntime(): boolean {
  return typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;
}

function normalizeSeverity(sev?: string): string {
  const upper = (sev || "HIGH").trim().toUpperCase();
  if (upper === "MODERATE") return "MEDIUM";
  if (SEVERITY_OPTIONS.includes(upper as (typeof SEVERITY_OPTIONS)[number])) {
    return upper;
  }
  return "HIGH";
}

function parseManagerTokens(raw: string): string[] {
  return raw
    .split(",")
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

function sameStringList(a: string[], b: string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export const SettingsModal: FC<SettingsModalProps> = ({ isOpen, onClose, onSaved }) => {
  const inTauri = isTauriRuntime();

  const [minSeverity, setMinSeverity] = useState("HIGH");
  const [autoSelectCVE, setAutoSelectCVE] = useState(true);
  const [ignoredManagers, setIgnoredManagers] = useState<string[]>([]);
  const [pinnedPackages, setPinnedPackages] = useState<string[]>([]);
  const [daemonInterval, setDaemonInterval] = useState("1h");
  const [daemonPort, setDaemonPort] = useState("9099");
  const [notifyOnCVEs, setNotifyOnCVEs] = useState(true);
  const [notifyOnOutdated, setNotifyOnOutdated] = useState(true);

  const [initialScanKey, setInitialScanKey] = useState("");
  const [initialDaemonRuntime, setInitialDaemonRuntime] = useState({ interval: "1h", port: 9099 });

  const [autostartEnabled, setAutostartEnabled] = useState(false);
  const [autostartBusy, setAutostartBusy] = useState(false);
  const [testNotifyStatus, setTestNotifyStatus] = useState<string | null>(null);

  const [managerInput, setManagerInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    let active = true;
    setLoading(true);
    setError(null);
    setManagerInput("");
    setTestNotifyStatus(null);

    void fetchConfig()
      .then((cfg) => {
        if (!active) return;
        const sev = normalizeSeverity(cfg.security?.min_severity);
        const auto = cfg.security?.auto_select_cve ?? true;
        const ignored = cfg.packages?.ignored_managers || [];
        const pinned = cfg.packages?.pinned || [];
        const interval = cfg.daemon?.interval || "1h";
        const port = cfg.daemon?.port || 9099;

        setMinSeverity(sev);
        setAutoSelectCVE(auto);
        setIgnoredManagers(ignored);
        setPinnedPackages(pinned);
        setDaemonInterval(interval);
        setDaemonPort(String(port));
        setNotifyOnCVEs(cfg.daemon?.notify_on_cves ?? true);
        setNotifyOnOutdated(cfg.daemon?.notify_on_outdated ?? true);
        setInitialScanKey(JSON.stringify({ sev, auto, ignored, pinned }));
        setInitialDaemonRuntime({ interval, port });
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Failed to load configuration");
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    if (inTauri) {
      void import("@tauri-apps/api/core")
        .then(({ invoke }) => invoke<boolean>("get_autostart_enabled"))
        .then((enabled) => {
          if (active) setAutostartEnabled(Boolean(enabled));
        })
        .catch(() => null);
    }

    return () => {
      active = false;
    };
  }, [isOpen, inTauri]);

  useEffect(() => {
    if (!isOpen) return;
    const handleKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !saving) {
        onClose();
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [isOpen, saving, onClose]);

  if (!isOpen) return null;

  const addManagersFromInput = () => {
    const tokens = parseManagerTokens(managerInput);
    if (tokens.length === 0) return;
    setIgnoredManagers((prev) => Array.from(new Set([...prev, ...tokens])));
    setManagerInput("");
  };

  const handleManagerInputKeyDown = (e: ReactKeyboardEvent<HTMLInputElement>) => {
    if (e.key === "Enter" || e.key === ",") {
      e.preventDefault();
      addManagersFromInput();
    }
  };

  const removeManager = (mgr: string) => {
    setIgnoredManagers((prev) => prev.filter((item) => item !== mgr));
  };

  const removePinned = (pkgId: string) => {
    setPinnedPackages((prev) => prev.filter((item) => item !== pkgId));
  };

  const handleToggleAutostart = async (next: boolean) => {
    setAutostartBusy(true);
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      const applied = await invoke<boolean>("set_autostart_enabled", { enabled: next });
      setAutostartEnabled(Boolean(applied));
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to update Launch at Login");
    } finally {
      setAutostartBusy(false);
    }
  };

  const handleSendTestNotification = async () => {
    setTestNotifyStatus(null);
    try {
      const { invoke } = await import("@tauri-apps/api/core");
      await invoke("send_test_notification");
      setTestNotifyStatus("Notification sent — click it to jump back in context.");
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to send test notification");
    }
  };

  const parsedPort = Number.parseInt(daemonPort, 10);
  const daemonRuntimeChanged =
    daemonInterval.trim() !== initialDaemonRuntime.interval ||
    (!Number.isNaN(parsedPort) && parsedPort !== initialDaemonRuntime.port);

  const handleSave = async () => {
    const trimmedInterval = daemonInterval.trim();
    if (!trimmedInterval) {
      setError("Daemon scan interval cannot be empty (e.g. 30m, 1h).");
      return;
    }
    if (Number.isNaN(parsedPort) || parsedPort < 1 || parsedPort > 65535) {
      setError("Daemon port must be between 1 and 65535.");
      return;
    }

    setSaving(true);
    setError(null);
    const extraTokens = parseManagerTokens(managerInput);
    const mergedManagers = Array.from(new Set([...ignoredManagers, ...extraTokens]));
    const nextScanKey = JSON.stringify({
      sev: minSeverity,
      auto: autoSelectCVE,
      ignored: mergedManagers,
      pinned: pinnedPackages,
    });
    const needsRescan = nextScanKey !== initialScanKey;

    try {
      await updateConfig({
        security: {
          min_severity: minSeverity,
          auto_select_cve: autoSelectCVE,
        },
        packages: {
          pinned: pinnedPackages,
          ignored_managers: mergedManagers,
        },
        daemon: {
          interval: trimmedInterval,
          port: parsedPort,
          notify_on_cves: notifyOnCVEs,
          notify_on_outdated: notifyOnOutdated,
        },
      });
      onSaved(needsRescan);
      onClose();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save configuration");
    } finally {
      setSaving(false);
    }
  };

  const extraTokensPreview = parseManagerTokens(managerInput);
  const willRescan = (() => {
    if (!initialScanKey) return false;
    try {
      const init = JSON.parse(initialScanKey) as {
        sev: string;
        auto: boolean;
        ignored: string[];
        pinned: string[];
      };
      const merged = Array.from(new Set([...ignoredManagers, ...extraTokensPreview]));
      return (
        init.sev !== minSeverity ||
        init.auto !== autoSelectCVE ||
        !sameStringList(init.ignored, merged) ||
        !sameStringList(init.pinned, pinnedPackages)
      );
    } catch {
      return false;
    }
  })();

  return (
    <div
      onClick={() => !saving && onClose()}
      className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/70 backdrop-blur-sm animate-in fade-in duration-150 cursor-pointer"
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="settings-modal-title"
        onClick={(e) => e.stopPropagation()}
        className="bg-zinc-950 border border-zinc-800 rounded-xl max-w-xl w-full flex flex-col shadow-2xl overflow-hidden cursor-default"
      >
        {/* Header */}
        <div className="px-5 py-3.5 border-b border-zinc-800 flex items-center justify-between bg-zinc-900/60">
          <div className="flex items-center gap-2.5">
            <Settings className="w-4 h-4 text-zinc-300" />
            <h2
              id="settings-modal-title"
              className="text-sm font-semibold text-zinc-100 font-mono tracking-tight"
            >
              Vanguard Settings
            </h2>
          </div>

          <button
            type="button"
            aria-label="Close settings modal"
            disabled={saving}
            onClick={onClose}
            className="p-1.5 text-zinc-400 hover:text-zinc-200 hover:bg-zinc-800 rounded-md transition-colors cursor-pointer disabled:opacity-40"
            title="Close (Esc)"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        {/* Body */}
        <div className="p-5 space-y-6 font-mono text-xs max-h-[75vh] overflow-y-auto">
          {error && (
            <div
              role="alert"
              className="bg-rose-950/70 border border-rose-800/80 rounded-md px-3 py-2 text-rose-200 text-[11px] break-words"
            >
              {error}
            </div>
          )}

          {loading ? (
            <div className="py-8 flex items-center justify-center gap-2 text-zinc-400">
              <Loader2 className="w-4 h-4 animate-spin" />
              <span>Loading configuration...</span>
            </div>
          ) : (
            <>
              {/* Security Policy */}
              <section className="space-y-3">
                <div className="flex items-center gap-1.5 text-zinc-200 font-semibold">
                  <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                  <span>Security Policy</span>
                </div>

                <div className="space-y-2">
                  <p className="text-[11px] font-sans text-zinc-400">
                    Minimum vulnerability severity for CLI exit thresholds and alert prioritization.
                  </p>
                  <div id="settings-min-severity" className="grid grid-cols-4 gap-2">
                    {SEVERITY_OPTIONS.map((sev) => {
                      const active = minSeverity === sev;
                      return (
                        <button
                          key={sev}
                          type="button"
                          onClick={() => setMinSeverity(sev)}
                          className={`px-2.5 py-2 rounded-md border text-[11px] font-bold transition-colors cursor-pointer ${
                            active
                              ? sev === "CRITICAL"
                                ? "bg-rose-950 text-rose-200 border-rose-500"
                                : sev === "HIGH"
                                  ? "bg-orange-950 text-orange-200 border-orange-500"
                                  : sev === "MEDIUM"
                                    ? "bg-amber-950 text-amber-200 border-amber-500"
                                    : "bg-zinc-800 text-zinc-100 border-zinc-500"
                              : "bg-zinc-900/80 text-zinc-400 border-zinc-800 hover:border-zinc-700 hover:text-zinc-200"
                          }`}
                        >
                          {sev}
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="flex items-start justify-between gap-4 bg-zinc-900/50 border border-zinc-800/80 rounded-lg p-3">
                  <div className="space-y-0.5">
                    <label
                      htmlFor="settings-auto-select-cve"
                      className="text-zinc-200 font-semibold cursor-pointer"
                    >
                      Auto-select CVE Remediations
                    </label>
                    <p className="text-[11px] font-sans text-zinc-400">
                      Automatically queue packages with active security advisories on scan.
                    </p>
                  </div>
                  <input
                    id="settings-auto-select-cve"
                    type="checkbox"
                    checked={autoSelectCVE}
                    onChange={(e) => setAutoSelectCVE(e.target.checked)}
                    className="mt-1 h-4 w-4 rounded bg-zinc-900 border-zinc-700 text-cyan-400 focus:ring-0 cursor-pointer"
                  />
                </div>
              </section>

              {/* Notifications & Background Daemon */}
              <section className="space-y-3 pt-4 border-t border-zinc-800/80">
                <div className="flex items-center gap-1.5 text-zinc-200 font-semibold">
                  <Bell className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Notifications & Background Daemon</span>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                  <label
                    htmlFor="settings-notify-cves"
                    className="flex items-start justify-between gap-3 bg-zinc-900/50 border border-zinc-800/80 rounded-lg p-3 cursor-pointer"
                  >
                    <div className="space-y-0.5">
                      <div className="text-zinc-200 font-semibold">Notify on New CVEs</div>
                      <p className="text-[11px] font-sans text-zinc-400">
                        Alert when security advisories appear.
                      </p>
                    </div>
                    <input
                      id="settings-notify-cves"
                      type="checkbox"
                      checked={notifyOnCVEs}
                      onChange={(e) => setNotifyOnCVEs(e.target.checked)}
                      className="mt-0.5 h-4 w-4 rounded bg-zinc-900 border-zinc-700 text-cyan-400 focus:ring-0 cursor-pointer"
                    />
                  </label>

                  <label
                    htmlFor="settings-notify-outdated"
                    className="flex items-start justify-between gap-3 bg-zinc-900/50 border border-zinc-800/80 rounded-lg p-3 cursor-pointer"
                  >
                    <div className="space-y-0.5">
                      <div className="text-zinc-200 font-semibold">Notify on Updates</div>
                      <p className="text-[11px] font-sans text-zinc-400">
                        Alert on newly outdated packages.
                      </p>
                    </div>
                    <input
                      id="settings-notify-outdated"
                      type="checkbox"
                      checked={notifyOnOutdated}
                      onChange={(e) => setNotifyOnOutdated(e.target.checked)}
                      className="mt-0.5 h-4 w-4 rounded bg-zinc-900 border-zinc-700 text-cyan-400 focus:ring-0 cursor-pointer"
                    />
                  </label>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div className="space-y-1.5">
                    <label
                      htmlFor="settings-daemon-interval"
                      className="flex items-center gap-1.5 text-zinc-300 font-semibold"
                    >
                      <Clock className="w-3 h-3 text-zinc-400" />
                      <span>Scan Interval</span>
                    </label>
                    <input
                      id="settings-daemon-interval"
                      type="text"
                      value={daemonInterval}
                      onChange={(e) => setDaemonInterval(e.target.value)}
                      placeholder="1h"
                      className="w-full bg-zinc-900 border border-zinc-800 rounded-md px-3 py-1.5 text-xs text-zinc-100 placeholder-zinc-500 focus:outline-none focus:border-zinc-600"
                    />
                    <div className="flex flex-wrap gap-1">
                      {INTERVAL_PRESETS.map((preset) => (
                        <button
                          key={preset}
                          type="button"
                          onClick={() => setDaemonInterval(preset)}
                          className={`px-2 py-0.5 rounded text-[10px] border cursor-pointer ${
                            daemonInterval.trim() === preset
                              ? "bg-zinc-800 text-zinc-100 border-zinc-500"
                              : "bg-zinc-900/70 text-zinc-400 border-zinc-800 hover:text-zinc-200"
                          }`}
                        >
                          {preset}
                        </button>
                      ))}
                    </div>
                  </div>

                  <div className="space-y-1.5">
                    <label
                      htmlFor="settings-daemon-port"
                      className="block text-zinc-300 font-semibold"
                    >
                      Daemon Port
                    </label>
                    <input
                      id="settings-daemon-port"
                      type="number"
                      min={1}
                      max={65535}
                      value={daemonPort}
                      onChange={(e) => setDaemonPort(e.target.value)}
                      className="w-full bg-zinc-900 border border-zinc-800 rounded-md px-3 py-1.5 text-xs text-zinc-100 placeholder-zinc-500 focus:outline-none focus:border-zinc-600"
                    />
                    <p className="text-[10px] font-sans text-zinc-500">
                      Loopback HTTP listener (`127.0.0.1`).
                    </p>
                  </div>
                </div>

                {daemonRuntimeChanged && (
                  <p className="text-[11px] font-sans text-amber-300 bg-amber-950/40 border border-amber-800/60 rounded-md px-3 py-1.5">
                    Restart the daemon (`vg daemon restart` or menu bar → Daemon → Restart) to apply
                    port or interval changes.
                  </p>
                )}

                {inTauri && (
                  <div className="bg-zinc-900/50 border border-zinc-800/80 rounded-lg p-3 space-y-2.5">
                    <div className="flex items-center gap-1.5 text-zinc-200 font-semibold">
                      <Monitor className="w-3.5 h-3.5 text-zinc-400" />
                      <span>Desktop App</span>
                    </div>

                    <div className="flex items-center justify-between gap-3">
                      <label
                        htmlFor="settings-autostart"
                        className="text-zinc-300 cursor-pointer font-sans text-[11px]"
                      >
                        Launch Vanguard menu bar app at login
                      </label>
                      <input
                        id="settings-autostart"
                        type="checkbox"
                        checked={autostartEnabled}
                        disabled={autostartBusy}
                        onChange={(e) => void handleToggleAutostart(e.target.checked)}
                        className="h-4 w-4 rounded bg-zinc-900 border-zinc-700 text-cyan-400 focus:ring-0 cursor-pointer disabled:opacity-40"
                      />
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                      <button
                        type="button"
                        onClick={() => void handleSendTestNotification()}
                        className="px-2.5 py-1.5 rounded-md bg-zinc-800 hover:bg-zinc-700 text-zinc-200 border border-zinc-700 text-[11px] cursor-pointer"
                      >
                        Send Test Notification
                      </button>
                      {testNotifyStatus && (
                        <span className="text-[10px] font-sans text-emerald-300">
                          {testNotifyStatus}
                        </span>
                      )}
                    </div>
                  </div>
                )}
              </section>

              {/* Packages */}
              <section className="space-y-4 pt-4 border-t border-zinc-800/80">
                <div className="space-y-2">
                  <label
                    htmlFor="settings-ignored-managers"
                    className="block text-zinc-200 font-semibold"
                  >
                    Ignored Package Managers
                  </label>
                  <p className="text-[11px] font-sans text-zinc-400">
                    Add manager IDs (e.g. cpan, mas, pip) separated by comma or Enter to skip during
                    scans.
                  </p>

                  <div className="flex items-center gap-2">
                    <input
                      id="settings-ignored-managers"
                      type="text"
                      value={managerInput}
                      onChange={(e) => setManagerInput(e.target.value)}
                      onKeyDown={handleManagerInputKeyDown}
                      placeholder="e.g. cpan, mas"
                      className="flex-1 bg-zinc-900 border border-zinc-800 rounded-md px-3 py-1.5 text-xs text-zinc-100 placeholder-zinc-500 focus:outline-none focus:border-zinc-600"
                    />
                    <button
                      type="button"
                      onClick={addManagersFromInput}
                      disabled={!managerInput.trim()}
                      className="px-2.5 py-1.5 rounded-md bg-zinc-800 hover:bg-zinc-700 text-zinc-200 border border-zinc-700 text-[11px] flex items-center gap-1 cursor-pointer disabled:opacity-40"
                    >
                      <Plus className="w-3.5 h-3.5" />
                      <span>Add</span>
                    </button>
                  </div>

                  {ignoredManagers.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5 pt-1">
                      {ignoredManagers.map((mgr) => (
                        <span
                          key={mgr}
                          className="inline-flex items-center gap-1.5 px-2 py-1 rounded bg-zinc-900 border border-zinc-700/80 text-zinc-200 text-[11px]"
                        >
                          <span>{mgr}</span>
                          <button
                            type="button"
                            aria-label={`Remove ${mgr}`}
                            onClick={() => removeManager(mgr)}
                            className="text-zinc-400 hover:text-rose-300 cursor-pointer"
                          >
                            <X className="w-3 h-3" />
                          </button>
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[11px] text-zinc-500 italic">No managers ignored.</p>
                  )}
                </div>

                <div className="space-y-2">
                  <div className="flex items-center gap-1.5 text-zinc-200 font-semibold">
                    <Pin className="w-3.5 h-3.5 text-zinc-400" />
                    <span>Pinned Packages</span>
                  </div>
                  {pinnedPackages.length > 0 ? (
                    <div className="flex flex-wrap gap-1.5">
                      {pinnedPackages.map((pkg) => (
                        <span
                          key={pkg}
                          className="inline-flex items-center gap-1.5 px-2 py-1 rounded bg-zinc-900 border border-zinc-700/80 text-zinc-200 text-[11px]"
                        >
                          <span>{pkg}</span>
                          <button
                            type="button"
                            aria-label={`Unpin ${pkg}`}
                            onClick={() => removePinned(pkg)}
                            className="text-zinc-400 hover:text-rose-300 cursor-pointer"
                          >
                            <X className="w-3 h-3" />
                          </button>
                        </span>
                      ))}
                    </div>
                  ) : (
                    <p className="text-[11px] text-zinc-500 italic">No packages pinned.</p>
                  )}
                </div>
              </section>
            </>
          )}
        </div>

        {/* Footer */}
        <div className="px-5 py-3 border-t border-zinc-800 bg-zinc-900/40 flex items-center justify-end gap-2 font-mono text-xs">
          <button
            type="button"
            disabled={saving}
            onClick={onClose}
            className="px-3 py-1.5 rounded-md bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-700 cursor-pointer disabled:opacity-40"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={loading || saving}
            onClick={() => void handleSave()}
            className="px-3.5 py-1.5 rounded-md bg-zinc-100 hover:bg-white text-zinc-950 font-semibold flex items-center gap-1.5 cursor-pointer disabled:opacity-40"
          >
            {saving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
            <span>{saving ? "Saving..." : willRescan ? "Save & Rescan" : "Save Settings"}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
