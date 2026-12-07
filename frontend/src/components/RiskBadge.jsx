import React from "react";

const LEVEL_STYLES = {
  Low: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  Medium: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  High: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  Critical: "bg-rose-500/15 text-rose-300 border-rose-500/40",
};

const ACTION_STYLES = {
  Allow: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  "Monitor / Warning": "bg-amber-500/15 text-amber-300 border-amber-500/30",
  "Flag / Investigate": "bg-orange-500/15 text-orange-300 border-orange-500/30",
  Block: "bg-rose-500/20 text-rose-200 border-rose-500/50 font-semibold",
};

export function RiskLevelBadge({ level }) {
  const cls = LEVEL_STYLES[level] || "bg-slate-700/40 text-slate-300 border-slate-600";
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-full text-xs font-medium border ${cls}`}>
      {level}
    </span>
  );
}

export function ActionBadge({ action }) {
  const cls = ACTION_STYLES[action] || "bg-slate-700/40 text-slate-300 border-slate-600";
  return (
    <span className={`inline-flex items-center px-2.5 py-0.5 rounded-md text-xs border ${cls}`}>
      {action}
    </span>
  );
}
