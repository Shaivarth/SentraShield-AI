import React, { useCallback, useEffect, useState } from "react";
import { ArrowRight, Database, Flame, RefreshCw, Zap } from "lucide-react";
import api from "../api/client";
import { useAuth } from "../context/AuthContext";
import KPICards from "../components/KPICards";
import URLScanner from "../components/URLScanner";
import ThreatCharts from "../components/ThreatCharts";
import RecentEventsTable from "../components/RecentEventsTable";
import CorrelatedIncidentsList from "../components/CorrelatedIncidentsList";
import SystemActivityFeed from "../components/SystemActivityFeed";
import { ActionBadge, RiskLevelBadge } from "../components/RiskBadge";

export default function DashboardPage() {
  const { canWrite } = useAuth();
  const [overview, setOverview] = useState(null);
  const [loading, setLoading] = useState(true);
  const [simulating, setSimulating] = useState(false);
  const [simResult, setSimResult] = useState(null);
  const [error, setError] = useState("");

  const fetchOverview = useCallback(async () => {
    try {
      const { data } = await api.get("/api/dashboard/overview");
      setOverview(data);
      setError("");
    } catch (err) {
      setError(err.response?.data?.detail || "Unable to load SOC telemetry.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchOverview();
  }, [fetchOverview]);

  const handleSimulateAttack = async () => {
    setSimulating(true);
    setError("");
    try {
      const { data } = await api.post("/api/events/simulate-attack");
      setSimResult(data);
      await fetchOverview();
    } catch (err) {
      setError(err.response?.data?.detail || "Attack simulation failed.");
    } finally {
      setSimulating(false);
    }
  };

  return (
    <div className="space-y-6">
      {/* Top Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center md:justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold tracking-tight text-slate-100">
            Security Operations Command Center
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Real-time URL XAI detection, 30-minute threat correlation &amp; dynamic risk scoring
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {overview?.kpis?.active_db_backend && (
            <span className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-soc-card border border-soc-border text-xs font-mono text-slate-300">
              <Database className="w-3.5 h-3.5 text-cyan-400" />
              DB: {overview.kpis.active_db_backend.toUpperCase()}
            </span>
          )}

          <button
            type="button"
            onClick={fetchOverview}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-soc-card border border-soc-border text-xs font-medium text-slate-200 hover:border-cyan-500/50 transition"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            Refresh
          </button>

          <button
            type="button"
            onClick={handleSimulateAttack}
            disabled={simulating || !canWrite}
            title={!canWrite ? "Analyst or Admin role required" : "Fire 4 correlated attack stages"}
            className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-gradient-to-r from-rose-500 to-amber-500 hover:from-rose-400 hover:to-amber-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-bold text-xs shadow-lg shadow-rose-500/20 transition"
          >
            <Zap className="w-4 h-4" />
            {simulating ? "Simulating Attack..." : "Simulate Multi-Stage Attack"}
          </button>
        </div>
      </div>

      {error && (
        <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs">
          {error}
        </div>
      )}

      {/* Live Attack Simulation Escalation Banner */}
      {simResult && (
        <div className="bg-rose-950/30 border border-rose-500/40 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Flame className="w-5 h-5 text-rose-400" />
              <span className="text-sm font-semibold text-rose-200">
                Multi-Stage Attack Simulation Completed
              </span>
              <span className="text-xs font-mono text-slate-300">
                Target: {simResult.target_user_id}
              </span>
            </div>
            <button
              type="button"
              onClick={() => setSimResult(null)}
              className="text-xs text-slate-400 hover:text-slate-200"
            >
              Dismiss
            </button>
          </div>

          <p className="text-xs text-slate-300">{simResult.message}</p>

          <div className="flex flex-wrap items-center gap-2">
            {simResult.stages.map((st, idx) => (
              <React.Fragment key={st.event_id}>
                <div className="bg-soc-surface border border-soc-border rounded-lg px-3 py-2 text-xs space-y-1">
                  <div className="font-mono text-[11px] text-slate-400">
                    Stage {st.stage_number}: {st.event_type}
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="font-mono font-bold text-slate-100">
                      {st.incident_risk_score.toFixed(2)}
                    </span>
                    <RiskLevelBadge level={st.risk_level} />
                    <ActionBadge action={st.recommended_action} />
                  </div>
                </div>
                {idx < simResult.stages.length - 1 && (
                  <ArrowRight className="w-4 h-4 text-rose-400 shrink-0" />
                )}
              </React.Fragment>
            ))}
          </div>
        </div>
      )}

      {/* KPI Cards */}
      <KPICards kpis={overview?.kpis} />

      {/* Live URL Scanner */}
      <URLScanner canWrite={canWrite} onScanComplete={fetchOverview} />

      {/* Recharts Analytics */}
      <ThreatCharts
        threatDistribution={overview?.threat_distribution}
        riskLevelOverview={overview?.risk_level_overview}
        sevenDayTrend={overview?.seven_day_trend}
      />

      {/* Correlated Incidents & Recent Events */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-6">
          <CorrelatedIncidentsList incidents={overview?.correlated_incidents} />
        </div>
        <div className="xl:col-span-6">
          <RecentEventsTable events={overview?.recent_events} />
        </div>
      </div>

      {/* System Activity Log */}
      <SystemActivityFeed logs={overview?.system_logs} />
    </div>
  );
}
