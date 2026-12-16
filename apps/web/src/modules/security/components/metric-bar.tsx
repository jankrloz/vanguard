import type { FC } from "react";
import { ShieldAlert, ShieldCheck, AlertTriangle, Pin, Package as PackageIcon } from "lucide-react";
import type { ScanSummary, FilterType } from "@/shared/types/types";

interface MetricBarProps {
  summary: ScanSummary;
  selectedCount: number;
  activeFilter: FilterType;
  isScanning: boolean;
  isUpgrading?: boolean;
  onFilterChange: (filter: FilterType) => void;
}

export const MetricBar: FC<MetricBarProps> = ({
  summary,
  selectedCount,
  activeFilter,
  isScanning,
  isUpgrading = false,
  onFilterChange,
}) => {
  const handleCardClick = (target: FilterType) => {
    if (isUpgrading) return;
    if (activeFilter === target && target !== "all") {
      onFilterChange("all");
    } else {
      onFilterChange(target);
    }
  };

  const isInitialScanning = isScanning && summary.total_packages === 0;

  return (
    <div className="grid grid-cols-2 lg:grid-cols-5 gap-2.5">
      {/* 1. Critical & CVEs */}
      <button
        type="button"
        onClick={() => handleCardClick("security")}
        aria-pressed={activeFilter === "security"}
        className={`text-left rounded-lg p-3 flex flex-col justify-between border transition-all cursor-pointer ${
          activeFilter === "security"
            ? "bg-rose-950/50 border-rose-500"
            : summary.security_fix_count > 0
              ? "bg-rose-950/20 border-rose-900/60 hover:border-rose-700 hover:bg-rose-950/30"
              : "bg-zinc-900/50 border-zinc-800/80 hover:border-zinc-700 hover:bg-zinc-900/80"
        }`}
      >
        <div className="flex items-center justify-between gap-1.5 w-full">
          <span
            className={`text-[11px] font-mono uppercase tracking-wider flex items-center gap-1.5 truncate ${
              summary.security_fix_count > 0 ? "text-rose-400 font-semibold" : "text-zinc-400"
            }`}
          >
            <ShieldAlert
              className={`w-3.5 h-3.5 shrink-0 ${summary.security_fix_count > 0 ? "text-rose-400" : "text-zinc-400"}`}
            />
            <span className="truncate">Vulnerabilities</span>
          </span>
          {activeFilter === "security" && (
            <span className="w-2 h-2 rounded-full bg-rose-400 shrink-0" title="Active filter" />
          )}
        </div>
        <div className="flex items-baseline justify-between gap-2 flex-wrap mt-2.5">
          {isInitialScanning ? (
            <span className="text-2xl font-mono font-semibold text-zinc-500 animate-pulse">--</span>
          ) : (
            <span
              className={`text-2xl font-mono font-semibold tabular-nums ${
                summary.security_fix_count > 0 ? "text-rose-300 font-bold" : "text-zinc-400"
              }`}
            >
              {summary.security_fix_count}
            </span>
          )}
          <div className="flex items-center gap-1.5 flex-wrap text-[11px] font-mono">
            {isInitialScanning ? (
              <span className="text-zinc-400">Scanning...</span>
            ) : summary.security_fix_count === 0 ? (
              <span className="text-zinc-400">Clean</span>
            ) : (
              <div className="flex items-center gap-1.5 flex-wrap">
                {(summary.critical_count ?? 0) > 0 && (
                  <span className="text-rose-400 font-bold">{summary.critical_count} Crit</span>
                )}
                {(summary.high_count ?? 0) > 0 && (
                  <span className="text-orange-400 font-medium">{summary.high_count} High</span>
                )}
                {(summary.medium_count ?? 0) > 0 && (
                  <span className="text-amber-400">{summary.medium_count} Med</span>
                )}
                {summary.critical_count === 0 &&
                  summary.high_count === 0 &&
                  summary.medium_count === 0 && (
                    <span className="text-rose-400">Action needed</span>
                  )}
              </div>
            )}
          </div>
        </div>
      </button>

      {/* 2. Safe Updates */}
      <button
        type="button"
        onClick={() => handleCardClick("safe")}
        aria-pressed={activeFilter === "safe"}
        className={`text-left rounded-lg p-3 flex flex-col justify-between border transition-all cursor-pointer ${
          activeFilter === "safe"
            ? "bg-emerald-950/40 border-emerald-500"
            : "bg-zinc-900/50 border-zinc-800/80 hover:border-zinc-700 hover:bg-zinc-900/80"
        }`}
      >
        <div className="flex items-center justify-between gap-1.5 w-full">
          <span className="text-[11px] font-mono uppercase tracking-wider text-emerald-400/90 flex items-center gap-1.5 truncate">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span className="truncate">Safe Updates</span>
          </span>
          {activeFilter === "safe" && (
            <span className="w-2 h-2 rounded-full bg-emerald-400 shrink-0" title="Active filter" />
          )}
        </div>
        <div className="flex items-baseline justify-between gap-2 flex-wrap mt-2.5">
          {isInitialScanning ? (
            <span className="text-2xl font-mono font-semibold text-zinc-500 animate-pulse">--</span>
          ) : (
            <span className="text-2xl font-mono font-semibold tabular-nums text-emerald-400">
              {summary.safe_count}
            </span>
          )}
          <span className="text-[11px] font-mono text-zinc-400">Minor &amp; Patch</span>
        </div>
      </button>

      {/* 3. Major Breaking */}
      <button
        type="button"
        onClick={() => handleCardClick("major")}
        aria-pressed={activeFilter === "major"}
        className={`text-left rounded-lg p-3 flex flex-col justify-between border transition-all cursor-pointer ${
          activeFilter === "major"
            ? "bg-amber-950/40 border-amber-500"
            : "bg-zinc-900/50 border-zinc-800/80 hover:border-zinc-700 hover:bg-zinc-900/80"
        }`}
      >
        <div className="flex items-center justify-between gap-1.5 w-full">
          <span className="text-[11px] font-mono uppercase tracking-wider text-amber-400/90 flex items-center gap-1.5 truncate">
            <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            <span className="truncate">Major Breaking</span>
          </span>
          {activeFilter === "major" && (
            <span className="w-2 h-2 rounded-full bg-amber-400 shrink-0" title="Active filter" />
          )}
        </div>
        <div className="flex items-baseline justify-between gap-2 flex-wrap mt-2.5">
          {isInitialScanning ? (
            <span className="text-2xl font-mono font-semibold text-zinc-500 animate-pulse">--</span>
          ) : (
            <span className="text-2xl font-mono font-semibold tabular-nums text-amber-300">
              {summary.major_count}
            </span>
          )}
          <span className="text-[11px] font-mono text-zinc-400">Review diff</span>
        </div>
      </button>

      {/* 4. All Updates */}
      <button
        type="button"
        onClick={() => handleCardClick("all")}
        aria-pressed={activeFilter === "all"}
        className={`text-left rounded-lg p-3 flex flex-col justify-between border transition-all cursor-pointer ${
          activeFilter === "all"
            ? "bg-zinc-900 border-zinc-500"
            : "bg-zinc-900/50 border-zinc-800/80 hover:border-zinc-700 hover:bg-zinc-900/80"
        }`}
      >
        <div className="flex items-center justify-between gap-1.5 w-full">
          <span className="text-[11px] font-mono uppercase tracking-wider text-zinc-400 flex items-center gap-1.5 truncate">
            <PackageIcon className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
            <span className="truncate">All Updates</span>
          </span>
          {activeFilter === "all" && (
            <span className="w-2 h-2 rounded-full bg-zinc-300 shrink-0" title="Active filter" />
          )}
        </div>
        <div className="flex items-baseline justify-between gap-2 flex-wrap mt-2.5">
          {isInitialScanning ? (
            <span className="text-2xl font-mono font-semibold text-zinc-500 animate-pulse">--</span>
          ) : (
            <span className="text-2xl font-mono font-semibold tabular-nums text-zinc-100">
              {summary.total_packages}
            </span>
          )}
          <span className="text-[11px] font-mono text-zinc-400">
            {isInitialScanning ? "Scanning..." : `${selectedCount} selected`}
          </span>
        </div>
      </button>

      {/* 5. Pinned / Held */}
      <button
        type="button"
        onClick={() => handleCardClick("pinned")}
        aria-pressed={activeFilter === "pinned"}
        className={`text-left rounded-lg p-3 flex flex-col justify-between border transition-all cursor-pointer ${
          activeFilter === "pinned"
            ? "bg-zinc-900 border-zinc-500"
            : "bg-zinc-900/50 border-zinc-800/80 hover:border-zinc-700 hover:bg-zinc-900/80"
        }`}
      >
        <div className="flex items-center justify-between gap-1.5 w-full">
          <span className="text-[11px] font-mono uppercase tracking-wider text-zinc-400 flex items-center gap-1.5 truncate">
            <Pin className="w-3.5 h-3.5 text-zinc-400 shrink-0" />
            <span className="truncate">Pinned / Held</span>
          </span>
          {activeFilter === "pinned" && (
            <span className="w-2 h-2 rounded-full bg-zinc-300 shrink-0" title="Active filter" />
          )}
        </div>
        <div className="flex items-baseline justify-between gap-2 flex-wrap mt-2.5">
          {isInitialScanning ? (
            <span className="text-2xl font-mono font-semibold text-zinc-500 animate-pulse">--</span>
          ) : (
            <span className="text-2xl font-mono font-semibold tabular-nums text-zinc-300">
              {summary.pinned_count}
            </span>
          )}
          <span className="text-[11px] font-mono text-zinc-400">Excluded</span>
        </div>
      </button>
    </div>
  );
};
