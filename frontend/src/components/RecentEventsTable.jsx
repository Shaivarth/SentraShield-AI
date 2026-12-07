import React from "react";
import { ActionBadge, RiskLevelBadge } from "./RiskBadge";

const EVENT_TYPE_LABELS = {
  phishing_message: "Phishing Email",
  malicious_url: "Malicious URL",
  suspicious_login: "Suspicious Login",
  unusual_transaction: "Unusual Transaction",
};

export default function RecentEventsTable({ events = [] }) {
  return (
    <div className="bg-soc-card border border-soc-border rounded-xl p-5 shadow-lg shadow-black/20">
      <div className="flex items-center justify-between mb-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-100">Recent Threat Events</h3>
          <p className="text-xs text-slate-400">Latest security signals evaluated by the risk engine</p>
        </div>
        <span className="text-xs font-mono text-slate-400">{events.length} shown</span>
      </div>

      <div className="overflow-x-auto">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-soc-border text-[11px] uppercase tracking-wider text-slate-400">
              <th className="py-2.5 pr-3">Subject</th>
              <th className="py-2.5 pr-3">Event Type</th>
              <th className="py-2.5 pr-3">Indicator</th>
              <th className="py-2.5 pr-3">Risk</th>
              <th className="py-2.5 pr-3">Tier</th>
              <th className="py-2.5">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-soc-border/60 text-xs">
            {events.map((ev) => (
              <tr key={ev.id} className="hover:bg-soc-surface/50 transition">
                <td className="py-2.5 pr-3 font-mono text-slate-200 whitespace-nowrap">
                  {ev.user_id}
                </td>
                <td className="py-2.5 pr-3 text-slate-300 whitespace-nowrap">
                  {EVENT_TYPE_LABELS[ev.event_type] || ev.event_type}
                </td>
                <td className="py-2.5 pr-3 font-mono text-slate-400 max-w-[180px] truncate">
                  {ev.domain || ev.source_ip || ev.url || "—"}
                </td>
                <td className="py-2.5 pr-3 font-mono font-semibold text-slate-100">
                  {ev.risk_score.toFixed(2)}
                </td>
                <td className="py-2.5 pr-3">
                  <RiskLevelBadge level={ev.risk_level} />
                </td>
                <td className="py-2.5 whitespace-nowrap">
                  <ActionBadge action={ev.recommended_action} />
                </td>
              </tr>
            ))}
            {events.length === 0 && (
              <tr>
                <td colSpan={6} className="py-6 text-center text-slate-500">
                  No security events recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
