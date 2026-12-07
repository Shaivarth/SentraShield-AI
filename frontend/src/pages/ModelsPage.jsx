import React, { useEffect, useState } from "react";
import { Award, Cpu } from "lucide-react";
import api from "../api/client";
import SystemActivityFeed from "../components/SystemActivityFeed";

export default function ModelsPage() {
  const [models, setModels] = useState([]);
  const [logs, setLogs] = useState([]);

  useEffect(() => {
    Promise.all([api.get("/api/dashboard/models"), api.get("/api/dashboard/logs")]).then(
      ([mRes, lRes]) => {
        setModels(mRes.data);
        setLogs(lRes.data);
      }
    );
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-2xl font-bold text-slate-100">ML Model Evaluation &amp; System Logs</h1>
        <p className="text-xs text-slate-400 mt-0.5">
          Benchmark comparison across Logistic Regression, Random Forest &amp; XGBoost
        </p>
      </div>

      <div className="bg-soc-card border border-soc-border rounded-xl p-5">
        <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2 mb-4">
          <Cpu className="w-4 h-4 text-cyan-400" />
          Trained Classifier Metrics
        </h2>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-soc-border text-[11px] uppercase text-slate-400">
                <th className="py-2.5 pr-4">Model</th>
                <th className="py-2.5 pr-4">Accuracy</th>
                <th className="py-2.5 pr-4">Precision</th>
                <th className="py-2.5 pr-4">Recall</th>
                <th className="py-2.5 pr-4">F1-Score</th>
                <th className="py-2.5 pr-4">ROC-AUC</th>
                <th className="py-2.5">Dataset</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border/60 font-mono">
              {models.map((m) => (
                <tr key={m.id} className={m.is_best ? "bg-cyan-500/5" : ""}>
                  <td className="py-3 pr-4 font-sans font-semibold text-slate-100 flex items-center gap-2">
                    {m.model_name}
                    {m.is_best && (
                      <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[10px] bg-emerald-500/15 border border-emerald-500/30 text-emerald-300">
                        <Award className="w-3 h-3" /> Active Best
                      </span>
                    )}
                  </td>
                  <td className="py-3 pr-4 text-slate-200">{(m.accuracy * 100).toFixed(2)}%</td>
                  <td className="py-3 pr-4 text-slate-200">{(m.precision * 100).toFixed(2)}%</td>
                  <td className="py-3 pr-4 text-slate-200">{(m.recall * 100).toFixed(2)}%</td>
                  <td className="py-3 pr-4 text-cyan-300 font-bold">{(m.f1_score * 100).toFixed(2)}%</td>
                  <td className="py-3 pr-4 text-slate-200">{m.roc_auc.toFixed(4)}</td>
                  <td className="py-3 text-slate-400">{m.dataset_name}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      <SystemActivityFeed logs={logs} />
    </div>
  );
}
