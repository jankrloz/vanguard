import { useState, useEffect, useCallback, useMemo, useRef } from "react";
import { Header } from "@/shared/ui/header";
import { MetricBar } from "@/modules/security/components/metric-bar";
import { PackageTable } from "@/modules/packages/components/package-table";
import { LogDrawer } from "@/modules/execution/components/log-drawer";
import { HistoryModal } from "@/modules/history/components/history-modal";
import { SettingsModal } from "@/modules/settings/components/settings-modal";
import {
  fetchStatus,
  fetchOutdated,
  triggerUpgrade,
  triggerClean,
  triggerTopgrade,
  triggerDoctor,
  triggerAudit,
  togglePin,
  cancelOperation,
  subscribeToEvents,
} from "@/shared/api/api";
import type {
  Package,
  ScanSummary,
  SystemStatus,
  UpgradeEvent,
  FilterType,
  OperationType,
} from "@/shared/types/types";

export type { OperationType };

const MAX_LOG_EVENTS = 500;
const FILTER_TARGETS = new Set<FilterType>([
  "all",
  "security",
  "safe",
  "major",
  "pinned",
  "queued",
]);

interface VanguardWindow extends Window {
  __VANGUARD_INITIAL_NAV__?: string;
}

export function App() {
  const [status, setStatus] = useState<SystemStatus | null>(null);
  const [packages, setPackages] = useState<Package[]>([]);
  const [activeFilter, setActiveFilter] = useState<FilterType>("all");
  const [summary, setSummary] = useState<ScanSummary>({
    total_packages: 0,
    safe_count: 0,
    major_count: 0,
    pinned_count: 0,
    security_fix_count: 0,
  });

  const [isScanning, setIsScanning] = useState(true);
  const [isUpgrading, setIsUpgrading] = useState(false);
  const [activeOperation, setActiveOperation] = useState<OperationType>(null);
  const activeOperationRef = useRef<OperationType>(null);
  const hasExplicitNavigationRef = useRef(false);
  const [confirmAction, setConfirmAction] = useState<"clean" | "topgrade" | null>(null);
  const [activeManager, setActiveManager] = useState<string | null>(null);
  const [completedManagers, setCompletedManagers] = useState<Record<string, "ok" | "failed">>({});
  const [completedPackages, setCompletedPackages] = useState<Record<string, "ok" | "failed">>({});
  const [events, setEvents] = useState<UpgradeEvent[]>([]);
  const [isLogOpen, setIsLogOpen] = useState(false);
  const [isHistoryOpen, setIsHistoryOpen] = useState(false);
  const [isConfigOpen, setIsConfigOpen] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const setOperation = useCallback((op: OperationType) => {
    activeOperationRef.current = op;
    setActiveOperation(op);
  }, []);

  const applyNavigationTarget = useCallback((rawTarget?: string | null) => {
    const target = (rawTarget || "").trim().toLowerCase();
    if (!target) return;
    if (target === "history") {
      setIsConfigOpen(false);
      setIsHistoryOpen(true);
      return;
    }
    if (target === "settings") {
      setIsHistoryOpen(false);
      setIsConfigOpen(true);
      return;
    }
    if (FILTER_TARGETS.has(target as FilterType)) {
      hasExplicitNavigationRef.current = true;
      setIsHistoryOpen(false);
      setIsConfigOpen(false);
      setActiveFilter(target as FilterType);
    }
  }, []);

  // Load status and packages
  const loadData = useCallback(async (refresh = false) => {
    setIsScanning(true);
    setError(null);
    fetchStatus()
      .then((sysStatus) => {
        if (sysStatus) setStatus(sysStatus);
      })
      .catch(() => null);
    try {
      const scanResult = await fetchOutdated(refresh);

      const pkgs: Package[] = (scanResult.packages || []).map((p) => ({
        ...p,
        selected: Boolean(p.selected && !p.pinned),
      }));
      const hasSecurity = pkgs.some((p) => p.has_vulnerability);

      setPackages(pkgs);
      const calculatedSummary = scanResult.summary || {
        total_packages: pkgs.length,
        safe_count: pkgs.filter((p) => p.safe).length,
        major_count: pkgs.filter((p) => p.change_type === "major").length,
        pinned_count: pkgs.filter((p) => p.pinned).length,
        security_fix_count: pkgs.filter((p) => p.has_vulnerability).length,
      };
      setSummary(calculatedSummary);

      // Default filter priority: Critical/CVEs first, then Safe (only when no explicit target set)
      setActiveFilter((current) => {
        if (hasExplicitNavigationRef.current) {
          return current;
        }
        if (current === "all" || current === "security" || current === "safe") {
          return hasSecurity ? "security" : "safe";
        }
        return current;
      });
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Failed to load package information";
      setError(msg);
    } finally {
      setIsScanning(false);
    }
  }, []);

  useEffect(() => {
    void loadData(false);

    // Subscribe to SSE log stream
    const unsubscribe = subscribeToEvents((event) => {
      if (event.type === "scan_complete") {
        void loadData(false);
        return;
      }

      setEvents((prev) => {
        const next = [...prev, event];
        return next.length > MAX_LOG_EVENTS ? next.slice(next.length - MAX_LOG_EVENTS) : next;
      });
      setIsLogOpen(true);

      if (event.type === "start") {
        setIsUpgrading(true);
        setActiveManager(null);
        setCompletedManagers({});
        setCompletedPackages({});
      } else if (event.type === "package_start") {
        if (event.package) setActiveManager(event.package);
      } else if (event.type === "package_done") {
        if (event.package) {
          const manager = event.package;
          setCompletedManagers((prev) => ({
            ...prev,
            [manager]: event.status === "failed" ? "failed" : "ok",
          }));
        }
      } else if (event.type === "package_result") {
        if (event.package) {
          const pkgId = event.package;
          setCompletedPackages((prev) => ({
            ...prev,
            [pkgId]: event.status === "failed" ? "failed" : "ok",
          }));
        }
      } else if (event.type === "complete" || event.type === "error") {
        const finishedOp = activeOperationRef.current;
        setIsUpgrading(false);
        setOperation(null);
        setActiveManager(null);
        if (event.type === "complete" || (event.type === "error" && finishedOp === "upgrade")) {
          setTimeout(() => {
            void loadData(true);
          }, 1200);
        }
      }
    });

    return () => {
      unsubscribe();
    };
  }, [loadData, setOperation]);

  useEffect(() => {
    if (typeof window === "undefined" || !("__TAURI_INTERNALS__" in window)) {
      return;
    }

    const win = window as VanguardWindow;
    if (win.__VANGUARD_INITIAL_NAV__) {
      applyNavigationTarget(win.__VANGUARD_INITIAL_NAV__);
      delete win.__VANGUARD_INITIAL_NAV__;
    }

    void import("@tauri-apps/api/core")
      .then(({ invoke }) => invoke<string | null>("take_pending_navigation"))
      .then((pending) => {
        if (pending) applyNavigationTarget(pending);
      })
      .catch(() => null);

    let disposed = false;
    let unlisten: (() => void) | undefined;
    void import("@tauri-apps/api/event")
      .then(({ listen }) =>
        listen<string>("vanguard:navigate", (ev) => {
          applyNavigationTarget(ev.payload);
        }),
      )
      .then((fn) => {
        if (disposed) {
          fn();
        } else {
          unlisten = fn;
        }
      })
      .catch(() => null);

    return () => {
      disposed = true;
      if (unlisten) unlisten();
    };
  }, [applyNavigationTarget]);

  // Toggle selection
  const handleTogglePackage = (id: string) => {
    if (isUpgrading) return;
    setPackages((prev) =>
      prev.map((p) => {
        if (p.id === id) {
          return { ...p, selected: !p.selected };
        }
        return p;
      }),
    );
  };

  const handleToggleManagerSelection = (manager: string) => {
    if (isUpgrading) return;
    setPackages((prev) => {
      const managerPkgs = prev.filter((p) => p.manager === manager && !p.pinned);
      const allSelected = managerPkgs.length > 0 && managerPkgs.every((p) => p.selected);
      return prev.map((p) => {
        if (p.manager === manager && !p.pinned) {
          return { ...p, selected: !allSelected };
        }
        return p;
      });
    });
  };

  const handleSelectSafe = () => {
    if (isUpgrading) return;
    setPackages((prev) => prev.map((p) => ({ ...p, selected: p.safe && !p.pinned })));
  };

  const handleSelectSecurity = () => {
    if (isUpgrading) return;
    setPackages((prev) =>
      prev.map((p) => ({ ...p, selected: Boolean(p.has_vulnerability && !p.pinned) })),
    );
  };

  const handleSelectAll = () => {
    if (isUpgrading) return;
    setPackages((prev) => prev.map((p) => ({ ...p, selected: !p.pinned })));
  };

  const handleDeselectAll = () => {
    if (isUpgrading) return;
    setPackages((prev) => prev.map((p) => ({ ...p, selected: false })));
  };

  const handleSelectOnlyFiltered = (filteredIds: string[]) => {
    if (isUpgrading) return;
    const targetSet = new Set(filteredIds);
    setPackages((prev) =>
      prev.map((p) => ({
        ...p,
        selected: targetSet.has(p.id) && !p.pinned,
      })),
    );
  };

  const handleDeselectFiltered = (filteredIds: string[]) => {
    if (isUpgrading) return;
    const targetSet = new Set(filteredIds);
    setPackages((prev) => prev.map((p) => (targetSet.has(p.id) ? { ...p, selected: false } : p)));
  };

  const handleUpgrade = async () => {
    const selected = packages.filter((p) => p.selected && !p.pinned);
    if (selected.length === 0 || isUpgrading || isScanning) return;

    setIsUpgrading(true);
    setOperation("upgrade");
    setIsLogOpen(true);
    setActiveManager(null);
    setCompletedManagers({});
    setCompletedPackages({});
    setEvents([]);

    try {
      const ids = selected.map((p) => p.id);
      await triggerUpgrade(ids);
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Upgrade request failed";
      setError(msg);
      setIsUpgrading(false);
      setOperation(null);
    }
  };

  const handleCancel = async () => {
    try {
      await cancelOperation();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Failed to cancel operation";
      setError(msg);
    }
  };

  const executeClean = async () => {
    setConfirmAction(null);
    if (isUpgrading || isScanning) return;
    setIsUpgrading(true);
    setOperation("clean");
    setIsLogOpen(true);
    setEvents([]);

    try {
      await triggerClean();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Clean request failed";
      setError(msg);
      setIsUpgrading(false);
      setOperation(null);
    }
  };

  const executeTopgrade = async () => {
    setConfirmAction(null);
    if (isUpgrading || isScanning) return;
    setIsUpgrading(true);
    setOperation("topgrade");
    setIsLogOpen(true);
    setEvents([]);

    try {
      await triggerTopgrade();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Topgrade sweep request failed";
      setError(msg);
      setIsUpgrading(false);
      setOperation(null);
    }
  };

  const executeDoctor = async () => {
    if (isUpgrading || isScanning) return;
    setIsUpgrading(true);
    setOperation("doctor");
    setIsLogOpen(true);
    setEvents([]);

    try {
      await triggerDoctor();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Doctor diagnostics request failed";
      setError(msg);
      setIsUpgrading(false);
      setOperation(null);
    }
  };

  const executeAudit = async () => {
    if (isUpgrading || isScanning) return;
    setIsUpgrading(true);
    setOperation("audit");
    setIsLogOpen(true);
    setEvents([]);

    try {
      await triggerAudit();
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Security posture audit request failed";
      setError(msg);
      setIsUpgrading(false);
      setOperation(null);
    }
  };

  const handleTogglePin = async (id: string) => {
    if (isUpgrading) return;
    try {
      const res = await togglePin(id);
      setPackages((prev) =>
        prev.map((p) => {
          if (p.id === id) {
            return {
              ...p,
              pinned: res.pinned,
              selected: res.pinned ? false : p.selected,
            };
          }
          return p;
        }),
      );
      setSummary((prev) => ({
        ...prev,
        pinned_count: res.pinned ? prev.pinned_count + 1 : Math.max(0, prev.pinned_count - 1),
      }));
    } catch (err: unknown) {
      const msg = err instanceof Error ? err.message : "Failed to toggle package pin";
      setError(msg);
    }
  };

  const { selectedCount, queuedCveCount, queuedSafeCount } = useMemo(() => {
    let total = 0;
    let cves = 0;
    let safe = 0;
    for (const p of packages) {
      if (p.selected && !p.pinned) {
        total++;
        if (p.has_vulnerability) {
          cves++;
        } else if (p.safe) {
          safe++;
        }
      }
    }
    return { selectedCount: total, queuedCveCount: cves, queuedSafeCount: safe };
  }, [packages]);

  // Keyboard shortcut: Cmd/Ctrl + Enter triggers upgrade
  useEffect(() => {
    const handleKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key === "Enter") {
        if (selectedCount > 0 && !isUpgrading && !isScanning && !isHistoryOpen && !isConfigOpen) {
          e.preventDefault();
          void handleUpgrade();
        }
      }
    };
    window.addEventListener("keydown", handleKeyDown);
    return () => window.removeEventListener("keydown", handleKeyDown);
  }, [selectedCount, isUpgrading, isScanning, isHistoryOpen, isConfigOpen, packages]);

  const showQueueDock = selectedCount > 0 && !isUpgrading && activeFilter !== "queued";
  const showLogTrigger = !isLogOpen && events.length > 0;

  return (
    <div className="min-h-screen bg-[#09090b] text-zinc-100 flex flex-col selection:bg-zinc-800">
      <Header
        status={status}
        selectedCount={selectedCount}
        securityCount={summary.security_fix_count}
        isScanning={isScanning}
        isUpgrading={isUpgrading}
        onScan={() => loadData(true)}
        onUpgrade={handleUpgrade}
        onOpenReview={() => setActiveFilter("queued")}
        onClean={() => setConfirmAction("clean")}
        onTopgrade={() => setConfirmAction("topgrade")}
        onDoctor={executeDoctor}
        onAudit={executeAudit}
        onOpenHistory={() => setIsHistoryOpen(true)}
        onOpenSettings={() => setIsConfigOpen(true)}
      />

      <main
        className={`flex-1 max-w-7xl w-full mx-auto px-4 sm:px-6 py-5 space-y-4 ${showQueueDock || showLogTrigger ? "pb-24" : ""}`}
      >
        {/* Confirmation Banner for System-Wide Actions */}
        {confirmAction && !isUpgrading && (
          <div
            role="alertdialog"
            aria-labelledby="confirm-action-title"
            className="bg-amber-950/60 border border-amber-700/80 rounded-lg p-3.5 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-3 animate-in fade-in"
          >
            <div className="space-y-0.5">
              <div id="confirm-action-title" className="font-mono font-semibold text-amber-200">
                {confirmAction === "topgrade"
                  ? "Confirm Deep System Maintenance Sweep (Topgrade)?"
                  : "Confirm Package Cache Cleanup?"}
              </div>
              <p className="text-zinc-300">
                {confirmAction === "topgrade"
                  ? "Topgrade will update Git repositories, language toolchains, shell frameworks, and system caches."
                  : "This will purge downloaded package manager caches, orphaned archives, and old build artifacts."}
              </p>
            </div>
            <div className="flex items-center gap-2 shrink-0 self-end sm:self-center font-mono">
              <button
                type="button"
                onClick={() => setConfirmAction(null)}
                className="px-3 py-1.5 rounded-md bg-zinc-900 hover:bg-zinc-800 text-zinc-300 border border-zinc-700 text-xs cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="button"
                onClick={confirmAction === "topgrade" ? executeTopgrade : executeClean}
                className="px-3 py-1.5 rounded-md bg-amber-400 hover:bg-amber-300 text-zinc-950 font-semibold text-xs cursor-pointer"
              >
                {confirmAction === "topgrade" ? "Run Topgrade Sweep" : "Clean Caches"}
              </button>
            </div>
          </div>
        )}

        {/* Error notification */}
        {error && (
          <div
            role="alert"
            className="bg-rose-950/70 border border-rose-800/80 rounded-lg p-3 text-xs text-rose-200 flex flex-wrap items-center justify-between gap-2"
          >
            <span className="break-words">{error}</span>
            <div className="flex items-center gap-2 shrink-0 font-mono">
              <button
                type="button"
                onClick={() => loadData(true)}
                className="px-2.5 py-1 rounded bg-rose-900/80 hover:bg-rose-800 text-rose-100 border border-rose-700 text-[11px] cursor-pointer"
              >
                Retry Scan
              </button>
              <button
                type="button"
                onClick={() => setError(null)}
                className="text-rose-300 hover:text-rose-100 text-[11px] px-2 py-1 cursor-pointer"
              >
                Dismiss
              </button>
            </div>
          </div>
        )}

        {/* Metrics Strip with interactive filter triggers */}
        <MetricBar
          summary={summary}
          selectedCount={selectedCount}
          activeFilter={activeFilter}
          isScanning={isScanning}
          isUpgrading={isUpgrading}
          onFilterChange={(f) => {
            hasExplicitNavigationRef.current = true;
            setActiveFilter(f);
          }}
        />

        {/* Package Table & Controls */}
        <PackageTable
          packages={packages}
          activeFilter={activeFilter}
          isScanning={isScanning}
          isUpgrading={isUpgrading}
          activeOperation={activeOperation}
          activeManager={activeManager}
          completedManagers={completedManagers}
          completedPackages={completedPackages}
          isModalOpen={isHistoryOpen || isConfigOpen}
          onFilterChange={(f) => {
            hasExplicitNavigationRef.current = true;
            setActiveFilter(f);
          }}
          onTogglePackage={handleTogglePackage}
          onTogglePin={handleTogglePin}
          onSelectSafe={handleSelectSafe}
          onSelectSecurity={handleSelectSecurity}
          onSelectAll={handleSelectAll}
          onDeselectAll={handleDeselectAll}
          onSelectOnlyFiltered={handleSelectOnlyFiltered}
          onDeselectFiltered={handleDeselectFiltered}
          onToggleManagerSelection={handleToggleManagerSelection}
          onUpgrade={handleUpgrade}
          onCancel={handleCancel}
        />
      </main>

      {/* Unified Responsive Floating Bottom Bar (prevents overlap between Queue Dock and Log Trigger) */}
      {(showQueueDock || showLogTrigger) && (
        <div className="fixed bottom-4 inset-x-0 z-30 px-3 flex flex-wrap items-center justify-center gap-2.5 pointer-events-none">
          {showQueueDock && (
            <div className="pointer-events-auto font-mono text-xs bg-zinc-950/95 border border-zinc-700/80 shadow-2xl rounded-full px-3.5 py-2 flex flex-wrap items-center justify-center gap-2.5 max-w-full backdrop-blur-md">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-cyan-400 shrink-0"></span>
                <span className="text-zinc-100 font-semibold whitespace-nowrap">
                  {selectedCount} queued
                </span>
                <span className="text-zinc-600 select-none">|</span>
                <div className="flex items-center gap-1.5 text-[11px] whitespace-nowrap">
                  {queuedCveCount > 0 && (
                    <span className="text-rose-400 font-medium">{queuedCveCount} CVEs</span>
                  )}
                  <span className="text-zinc-300">{queuedSafeCount} Safe</span>
                </div>
              </div>

              <div className="flex items-center gap-2 pl-2 border-l border-zinc-800">
                <button
                  type="button"
                  onClick={() => setActiveFilter("queued")}
                  className="px-2.5 py-1 rounded-full bg-zinc-900 hover:bg-zinc-800 text-zinc-200 hover:text-white border border-zinc-700/80 text-[11px] font-medium transition-colors cursor-pointer whitespace-nowrap"
                >
                  Review Queue
                </button>
                <button
                  type="button"
                  onClick={handleUpgrade}
                  className="px-3 py-1 rounded-full bg-zinc-100 hover:bg-white text-zinc-950 text-[11px] font-semibold transition-colors shadow-sm cursor-pointer whitespace-nowrap"
                >
                  Upgrade Now
                </button>
              </div>
            </div>
          )}

          {showLogTrigger && (
            <button
              type="button"
              onClick={() => setIsLogOpen(true)}
              className="pointer-events-auto font-mono text-xs bg-zinc-900/95 hover:bg-zinc-800 text-zinc-200 border border-zinc-700/80 px-3.5 py-2 rounded-full shadow-lg flex items-center gap-2 transition-all cursor-pointer whitespace-nowrap backdrop-blur-md"
            >
              <span className="w-2 h-2 rounded-full bg-emerald-400 shrink-0"></span>
              <span>View Execution Logs ({events.length})</span>
            </button>
          )}
        </div>
      )}

      {/* Slide-over Log Drawer */}
      <LogDrawer
        isOpen={isLogOpen}
        isUpgrading={isUpgrading}
        events={events}
        onClose={() => setIsLogOpen(false)}
        onClear={() => setEvents([])}
      />

      {/* Audit History Modal */}
      <HistoryModal isOpen={isHistoryOpen} onClose={() => setIsHistoryOpen(false)} />

      {/* Settings Modal */}
      <SettingsModal
        isOpen={isConfigOpen}
        onClose={() => setIsConfigOpen(false)}
        onSaved={(needsRescan) => {
          if (needsRescan) void loadData(true);
        }}
      />
    </div>
  );
}

export default App;
