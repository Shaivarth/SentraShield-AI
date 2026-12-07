import React from "react";
import { Terminal } from "lucide-react";

const LEVEL_COLOR = {
  INFO: "text-cyan-300",
  WARNING: "text-amber-300",
  CRITICAL: "text-rose-300",
};

export default function SystemActivityFeed({ logs = [] }) {
  return (
    <div className="bg-soc-card border border-soc-border rounded-xl p-5 shadow-lg shadow-black/20">
      <div className="flex items-center justify-between mb-4">
        <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
          <Terminal className="w-4 h-4 text-cyan-400" />
          System Activity Log
        </h3>
        <span className="text-xs font-mono text-slate-400">Live audit trail</span>
      </div>

      <div className="space-y-2 max-h-72 overflow-y-auto pr-1">
        {logs.map((log) => (
          <div
            key={log.id}
            className="text-xs bg-soc-surface/60 border border-soc-border/70 rounded-lg px-3 py-2 flex flex-col gap-0.5"
          >
            <div className="flex items-center justify-between gap-2">
              <span className={`font-mono font-semibold ${LEVEL_COLOR[log.level] || "text-slate-300"}`}>
                [{log.level}] {log.action}
              </span>
              <span className="text-[11px] font-mono text-slate-500">
                {new Date(log.created_at).toLocaleTimeString()}
              </span>
            </div>
            <p className="text-slate-300 leading-relaxed">{log.details}</p>
            <span className="text-[10px] font-mono text-slate-500">
              actor: {log.actor} &middot; {log.category}
            </span>
          </div>
        ))}

        {logs.length === 0 && (
          <p className="text-xs text-slate-500 text-center py-4">No activity logs yet.</p>
        )}
      </div>
    </div>
  );
}
