import React, { useState } from "react";
import { Search, ShieldAlert, ShieldCheck, Sparkles } from "lucide-react";
import api from "../api/client";
import RiskGauge from "./RiskGauge";
import { ActionBadge } from "./RiskBadge";

const PRESET_URLS = [
  {
    label: "Suspicious Phishing URL",
    url: "http://paypal-secure-verify.192-168-42-10.tk/auth/login.php?session=x928ka&confirm=true",
  },
  {
    label: "Legitimate HTTPS Docs",
    url: "https://developer.mozilla.org/en-US/docs/Web/Security",
  },
];

export default function URLScanner({ canWrite, onScanComplete }) {
  const [url, setUrl] = useState(PRESET_URLS[0].url);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const handleScan = async (e) => {
    e.preventDefault();
    if (!url.trim()) return;
    setLoading(true);
    setError("");
    try {
      const { data } = await api.post("/api/url/scan", { url: url.trim() });
      setResult(data);
      if (onScanComplete) onScanComplete(data);
    } catch (err) {
      setError(err.response?.data?.detail || "Failed to scan URL.");
    } finally {
      setLoading(false);
    }
  };

  const maxAbsShap = result?.shap_explanations?.length
    ? Math.max(...result.shap_explanations.map((s) => Math.abs(s.shap_value)), 0.01)
    : 1;

  return (
    <div className="bg-soc-card border border-soc-border rounded-xl p-5 shadow-lg shadow-black/20">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-2 mb-4">
        <div>
          <h2 className="text-base font-semibold text-slate-100 flex items-center gap-2">
            <Sparkles className="w-4 h-4 text-cyan-400" />
            Live URL Scanner &amp; SHAP Explainability
          </h2>
          <p className="text-xs text-slate-400">
            Real-time lexical + entropy classification with feature-level SHAP attributions
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          {PRESET_URLS.map((preset) => (
            <button
              key={preset.label}
              type="button"
              onClick={() => setUrl(preset.url)}
              className="text-xs px-2.5 py-1 rounded-md bg-soc-surface border border-soc-border text-slate-300 hover:border-cyan-500/50 hover:text-cyan-300 transition"
            >
              {preset.label}
            </button>
          ))}
        </div>
      </div>

      <form onSubmit={handleScan} className="flex flex-col sm:flex-row gap-3">
        <div className="relative flex-1">
          <Search className="w-4 h-4 text-slate-400 absolute left-3.5 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={url}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="Enter URL to inspect (e.g., http://secure-login-verify.tk/auth)"
            className="w-full pl-10 pr-4 py-2.5 rounded-lg bg-soc-surface border border-soc-border text-sm font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-400"
          />
        </div>
        <button
          type="submit"
          disabled={loading || !canWrite}
          title={!canWrite ? "Viewer role is read-only" : "Analyze URL"}
          className="px-5 py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 disabled:cursor-not-allowed text-slate-950 font-semibold text-sm transition whitespace-nowrap"
        >
          {loading ? "Analyzing..." : "Scan URL"}
        </button>
      </form>

      {error && (
        <div className="mt-3 p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs">
          {error}
        </div>
      )}

      {result && (
        <div className="mt-5 pt-5 border-t border-soc-border grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-5 bg-soc-surface/70 border border-soc-border rounded-xl p-4 flex flex-col justify-between">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                {result.predicted_class === "malicious" ? (
                  <ShieldAlert className="w-5 h-5 text-rose-400" />
                ) : (
                  <ShieldCheck className="w-5 h-5 text-emerald-400" />
                )}
                <span
                  className={`text-sm font-bold uppercase tracking-wide ${
                    result.predicted_class === "malicious" ? "text-rose-300" : "text-emerald-300"
                  }`}
                >
                  {result.predicted_class}
                </span>
              </div>
              <ActionBadge action={result.recommended_action} />
            </div>

            <div className="my-2">
              <RiskGauge score={result.risk_score} level={result.risk_level} />
            </div>

            <div className="grid grid-cols-2 gap-3 text-xs border-t border-soc-border pt-3">
              <div>
                <p className="text-slate-400">Confidence</p>
                <p className="font-mono text-sm font-semibold text-slate-100">
                  {(result.confidence_score * 100).toFixed(1)}%
                </p>
              </div>
              <div>
                <p className="text-slate-400">ML Model</p>
                <p className="font-mono text-sm font-semibold text-cyan-300">{result.model_used}</p>
              </div>
            </div>
          </div>

          <div className="lg:col-span-7 bg-soc-surface/70 border border-soc-border rounded-xl p-4">
            <div className="flex items-center justify-between mb-3">
              <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                Top SHAP Feature Contributions
              </h3>
              <span className="text-[11px] text-slate-400">
                <span className="text-rose-400">Red = Risk ↑</span> &middot;{" "}
                <span className="text-emerald-400">Green = Risk ↓</span>
              </span>
            </div>

            <div className="space-y-2.5">
              {result.shap_explanations.map((item) => {
                const widthPct = Math.max(8, Math.round((Math.abs(item.shap_value) / maxAbsShap) * 100));
                const increases = item.impact === "increases_risk";
                return (
                  <div key={item.feature} className="space-y-1">
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-slate-200 font-medium">
                        {item.label}{" "}
                        <span className="text-slate-400 font-mono">({item.value})</span>
                      </span>
                      <span
                        className={`font-mono ${
                          increases ? "text-rose-300" : "text-emerald-300"
                        }`}
                      >
                        {item.shap_value >= 0 ? "+" : ""}
                        {item.shap_value.toFixed(4)}
                      </span>
                    </div>
                    <div className="w-full h-2 bg-slate-800 rounded-full overflow-hidden">
                      <div
                        className={`h-full rounded-full ${
                          increases ? "bg-rose-500" : "bg-emerald-500"
                        }`}
                        style={{ width: `${widthPct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
