import React from "react";
import { Activity, AlertTriangle, Cpu, GitMerge } from "lucide-react";

export default function KPICards({ kpis }) {
  const cards = [
    {
      label: "Total Analysed Events",
      value: kpis?.total_analysed_events ?? 0,
      sub: "Events & URL scans ingested",
      icon: Activity,
      accent: "text-cyan-400 bg-cyan-500/10 border-cyan-500/20",
    },
    {
      label: "Detected Threats",
      value: kpis?.detected_threats ?? 0,
      sub: "Medium, High & Critical flags",
      icon: AlertTriangle,
      accent: "text-rose-400 bg-rose-500/10 border-rose-500/20",
    },
    {
      label: "Correlated Incidents",
      value: kpis?.correlated_incidents ?? 0,
      sub: "Multi-stage attack chains",
      icon: GitMerge,
      accent: "text-amber-400 bg-amber-500/10 border-amber-500/20",
    },
    {
      label: "Model Accuracy",
      value: `${(kpis?.model_accuracy ?? 0).toFixed(2)}%`,
      sub: `Active: ${kpis?.best_model_name || "XGBoost"}`,
      icon: Cpu,
      accent: "text-emerald-400 bg-emerald-500/10 border-emerald-500/20",
    },
  ];

  return (
    <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
      {cards.map((card) => {
        const Icon = card.icon;
        return (
          <div
            key={card.label}
            className="bg-soc-card border border-soc-border rounded-xl p-5 flex items-start justify-between shadow-lg shadow-black/20"
          >
            <div>
              <p className="text-xs font-medium uppercase tracking-wider text-slate-400">
                {card.label}
              </p>
              <p className="mt-2 text-3xl font-bold font-mono text-slate-100">
                {card.value}
              </p>
              <p className="mt-1 text-xs text-slate-400">{card.sub}</p>
            </div>
            <div className={`p-3 rounded-lg border ${card.accent}`}>
              <Icon className="w-5 h-5" />
            </div>
          </div>
        );
      })}
    </div>
  );
}
