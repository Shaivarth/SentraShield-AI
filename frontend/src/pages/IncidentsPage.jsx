import React, { useCallback, useEffect, useState } from "react";
import { ArrowRight, Bell, GitMerge } from "lucide-react";
import api from "../api/client";
import { useAuth } from "../context/AuthContext";
import { ActionBadge, RiskLevelBadge } from "../components/RiskBadge";

export default function IncidentsPage() {
  const { canWrite } = useAuth();
  const [incidents, setIncidents] = useState([]);
  const [alerts, setAlerts] = useState([]);

  const loadData = useCallback(async () => {
    const [incRes, alertRes] = await Promise.all([
      api.get("/api/incidents"),
      api.get("/api/alerts"),
    ]);
    setIncidents(incRes.data);
    setAlerts(alertRes.data);
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const updateIncidentStatus = async (id, status) => {
    await api.patch(`/api/incidents/${id}/status`, { status });
    loadData();
  };

  const updateAlertStatus = async (id, status) => {
    await api.patch(`/api/alerts/${id}/status`, { status });
    loadData();
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">Correlated Incidents &amp; Alerts</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Investigate multi-stage attack chains and manage threat alert lifecycle
        </p>
      </div>

      <div className="bg-soc-card border border-soc-border rounded-xl p-5 space-y-4">
        <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
          <GitMerge className="w-4 h-4 text-amber-400" />
          Correlated Incidents ({incidents.length})
        </h2>

        <div className="space-y-3">
          {incidents.map((inc) => (
            <div
              key={inc.id}
              className="bg-soc-surface border border-soc-border rounded-lg p-4 space-y-3"
            >
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div className="flex items-center gap-2.5">
                  <span className="font-mono text-xs font-bold text-cyan-300">INC-{inc.id}</span>
                  <span className="font-mono text-xs text-slate-200">{inc.subject_user_id}</span>
                  <span className="text-xs text-slate-500">({inc.event_count} events)</span>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-xs font-bold text-slate-100">
                    Score: {inc.combined_risk_score.toFixed(2)}
                  </span>
                  <RiskLevelBadge level={inc.risk_level} />
                  <ActionBadge action={inc.recommended_action} />
                  {canWrite && (
                    <select
                      value={inc.status}
                      onChange={(e) => updateIncidentStatus(inc.id, e.target.value)}
                      className="text-xs bg-soc-card border border-soc-border rounded px-2 py-1 text-slate-200"
                    >
                      <option value="open">Open</option>
                      <option value="investigating">Investigating</option>
                      <option value="resolved">Resolved</option>
                    </select>
                  )}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {inc.attack_stages_json.map((st, idx) => (
                  <React.Fragment key={`${inc.id}-st-${idx}`}>
                    <span className="px-2.5 py-1 rounded bg-slate-800 border border-slate-700 text-xs text-slate-200">
                      {st}
                    </span>
                    {idx < inc.attack_stages_json.length - 1 && (
                      <ArrowRight className="w-3.5 h-3.5 text-amber-400" />
                    )}
                  </React.Fragment>
                ))}
              </div>
            </div>
          ))}
        </div>
      </div>

      <div className="bg-soc-card border border-soc-border rounded-xl p-5 space-y-4">
        <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
          <Bell className="w-4 h-4 text-rose-400" />
          Threat Alerts ({alerts.length})
        </h2>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-soc-border text-[11px] uppercase text-slate-400">
                <th className="py-2 pr-3">Alert</th>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Risk</th>
                <th className="py-2 pr-3">Action</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border/60">
              {alerts.map((al) => (
                <tr key={al.id}>
                  <td className="py-2.5 pr-3">
                    <p className="font-semibold text-slate-200">{al.title}</p>
                    <p className="text-slate-400 text-[11px]">{al.description}</p>
                  </td>
                  <td className="py-2.5 pr-3">
                    <RiskLevelBadge level={al.severity} />
                  </td>
                  <td className="py-2.5 pr-3 font-mono font-bold text-slate-100">
                    {al.risk_score.toFixed(2)}
                  </td>
                  <td className="py-2.5 pr-3 whitespace-nowrap">
                    <ActionBadge action={al.recommended_action} />
                  </td>
                  <td className="py-2.5">
                    {canWrite ? (
                      <select
                        value={al.status}
                        onChange={(e) => updateAlertStatus(al.id, e.target.value)}
                        className="text-xs bg-soc-surface border border-soc-border rounded px-2 py-1 text-slate-200"
                      >
                        <option value="open">Open</option>
                        <option value="investigating">Investigating</option>
                        <option value="resolved">Resolved</option>
                      </select>
                    ) : (
                      <span className="uppercase font-mono text-slate-300">{al.status}</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
