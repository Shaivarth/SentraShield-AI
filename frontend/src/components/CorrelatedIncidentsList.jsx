import React from "react";
import { ArrowRight, GitMerge } from "lucide-react";
import { ActionBadge, RiskLevelBadge } from "./RiskBadge";

export default function CorrelatedIncidentsList({ incidents = [] }) {
  return (
    <div className="bg-soc-card border border-soc-border rounded-xl p-5 shadow-lg shadow-black/20">
      <div className="flex items-center justify-between mb-4">
        <div>
          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <GitMerge className="w-4 h-4 text-amber-400" />
            Correlated Multi-Stage Incidents
          </h3>
          <p className="text-xs text-slate-400">
            Attack chains grouped by user &amp; shared IOCs within the 30-min window
          </p>
        </div>
        <span className="text-xs font-mono text-slate-400">{incidents.length} active</span>
      </div>

      <div className="space-y-3">
        {incidents.map((inc) => (
          <div
            key={inc.id}
            className="bg-soc-surface/80 border border-soc-border rounded-lg p-3.5 space-y-2.5"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <span className="text-xs font-mono text-cyan-300 font-semibold">
                  INC-{inc.id}
                </span>
                <span className="mx-2 text-slate-600">|</span>
                <span className="text-xs font-mono text-slate-200">
                  {inc.subject_user_id}
                </span>
              </div>
              <div className="flex items-center gap-2">
                <span className="font-mono text-xs font-bold text-slate-100">
                  {inc.combined_risk_score.toFixed(2)}
                </span>
                <RiskLevelBadge level={inc.risk_level} />
                <ActionBadge action={inc.recommended_action} />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              {(inc.attack_stages_json || []).map((stage, idx) => (
                <React.Fragment key={`${inc.id}-${idx}`}>
                  <span className="px-2 py-0.5 rounded bg-slate-800 border border-slate-700 text-[11px] text-slate-200">
                    {stage}
                  </span>
                  {idx < inc.attack_stages_json.length - 1 && (
                    <ArrowRight className="w-3 h-3 text-amber-400 shrink-0" />
                  )}
                </React.Fragment>
              ))}
            </div>

            {inc.shared_indicators_json?.length > 0 && (
              <div className="flex flex-wrap gap-1.5 pt-1">
                {inc.shared_indicators_json.map((ioc) => (
                  <span
                    key={ioc}
                    className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-500/10 border border-cyan-500/20 text-cyan-300"
                  >
                    {ioc}
                  </span>
                ))}
              </div>
            )}
          </div>
        ))}

        {incidents.length === 0 && (
          <p className="text-xs text-slate-500 py-6 text-center">
            No correlated incidents detected yet.
          </p>
        )}
      </div>
    </div>
  );
}
