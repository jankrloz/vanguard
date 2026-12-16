import { useState, useEffect, type FC, type KeyboardEvent as ReactKeyboardEvent } from "react";
import { X, Settings, Loader2, ShieldAlert, Plus } from "lucide-react";
import { fetchConfig, updateConfig } from "@/shared/api/api";

interface SettingsModalProps {
  isOpen: boolean;
  onClose: () => void;
  onSaved: () => void;
}

const SEVERITY_OPTIONS = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;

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

export const SettingsModal: FC<SettingsModalProps> = ({ isOpen, onClose, onSaved }) => {
  const [minSeverity, setMinSeverity] = useState("HIGH");
  const [autoSelectCVE, setAutoSelectCVE] = useState(true);
  const [ignoredManagers, setIgnoredManagers] = useState<string[]>([]);
  const [pinnedPackages, setPinnedPackages] = useState<string[]>([]);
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

    void fetchConfig()
      .then((cfg) => {
        if (!active) return;
        setMinSeverity(normalizeSeverity(cfg.security?.min_severity));
        setAutoSelectCVE(cfg.security?.auto_select_cve ?? true);
        setIgnoredManagers(cfg.packages?.ignored_managers || []);
        setPinnedPackages(cfg.packages?.pinned || []);
      })
      .catch((err: unknown) => {
        if (!active) return;
        setError(err instanceof Error ? err.message : "Failed to load configuration");
      })
      .finally(() => {
        if (active) setLoading(false);
      });

    return () => {
      active = false;
    };
  }, [isOpen]);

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

  const handleSave = async () => {
    setSaving(true);
    setError(null);
    const extraTokens = parseManagerTokens(managerInput);
    const mergedManagers = Array.from(new Set([...ignoredManagers, ...extraTokens]));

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
      });
      onSaved();
      onClose();
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to save configuration");
    } finally {
      setSaving(false);
    }
  };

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
        className="bg-zinc-950 border border-zinc-800 rounded-xl max-w-lg w-full flex flex-col shadow-2xl overflow-hidden cursor-default"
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
        <div className="p-5 space-y-5 font-mono text-xs">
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
              {/* Minimum Severity Threshold */}
              <div className="space-y-2">
                <label
                  htmlFor="settings-min-severity"
                  className="flex items-center gap-1.5 text-zinc-200 font-semibold"
                >
                  <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                  <span>Minimum Vulnerability Severity</span>
                </label>
                <p className="text-[11px] font-sans text-zinc-400">
                  Controls CLI exit threshold and security alert prioritization across scans.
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

              {/* Auto-select CVE fixes */}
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

              {/* Ignored Package Managers */}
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
            <span>{saving ? "Saving..." : "Save & Rescan"}</span>
          </button>
        </div>
      </div>
    </div>
  );
};
