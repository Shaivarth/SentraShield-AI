import React from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Legend,
  Line,
  LineChart,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";

const PIE_COLORS = ["#22D3EE", "#F43F5E", "#F59E0B", "#A855F7", "#10B981"];

const RISK_BAR_COLORS = {
  Low: "#10B981",
  Medium: "#F59E0B",
  High: "#F97316",
  Critical: "#F43F5E",
};

const tooltipStyle = {
  backgroundColor: "#0D1424",
  borderColor: "#1E293B",
  borderRadius: "8px",
  color: "#E2E8F0",
  fontSize: "12px",
};

export default function ThreatCharts({
  threatDistribution = [],
  riskLevelOverview = [],
  sevenDayTrend = [],
}) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
      {/* Threat Distribution Donut Chart */}
      <div className="bg-soc-card border border-soc-border rounded-xl p-5 shadow-lg shadow-black/20">
        <h3 className="text-sm font-semibold text-slate-100 mb-1">Threat Distribution</h3>
        <p className="text-xs text-slate-400 mb-3">Breakdown across telemetry &amp; scanner channels</p>
        <div className="h-60">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={threatDistribution}
                dataKey="value"
                nameKey="name"
                innerRadius={52}
                outerRadius={80}
                paddingAngle={3}
              >
                {threatDistribution.map((entry, idx) => (
                  <Cell key={entry.name} fill={PIE_COLORS[idx % PIE_COLORS.length]} />
                ))}
              </Pie>
              <Tooltip contentStyle={tooltipStyle} />
              <Legend wrapperStyle={{ fontSize: "11px", color: "#94A3B8" }} />
            </PieChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Risk Level Overview Bar Chart */}
      <div className="bg-soc-card border border-soc-border rounded-xl p-5 shadow-lg shadow-black/20">
        <h3 className="text-sm font-semibold text-slate-100 mb-1">Risk Level Overview</h3>
        <p className="text-xs text-slate-400 mb-3">Volume across Allow / Warn / Flag / Block tiers</p>
        <div className="h-60">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={riskLevelOverview}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
              <XAxis dataKey="level" stroke="#94A3B8" fontSize={12} />
              <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
              <Tooltip contentStyle={tooltipStyle} />
              <Bar dataKey="count" radius={[6, 6, 0, 0]}>
                {riskLevelOverview.map((entry) => (
                  <Cell
                    key={entry.level}
                    fill={RISK_BAR_COLORS[entry.level] || "#22D3EE"}
                  />
                ))}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* 7-Day Threat Trend Line Chart */}
      <div className="bg-soc-card border border-soc-border rounded-xl p-5 shadow-lg shadow-black/20">
        <h3 className="text-sm font-semibold text-slate-100 mb-1">7-Day Threat Trend</h3>
        <p className="text-xs text-slate-400 mb-3">Analysed telemetry vs flagged threats</p>
        <div className="h-60">
          <ResponsiveContainer width="100%" height="100%">
            <LineChart data={sevenDayTrend}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1E293B" />
              <XAxis dataKey="date" stroke="#94A3B8" fontSize={11} />
              <YAxis stroke="#94A3B8" fontSize={12} allowDecimals={false} />
              <Tooltip contentStyle={tooltipStyle} />
              <Legend wrapperStyle={{ fontSize: "11px" }} />
              <Line
                type="monotone"
                dataKey="analysed_events"
                name="Analysed"
                stroke="#22D3EE"
                strokeWidth={2}
                dot={{ r: 3 }}
              />
              <Line
                type="monotone"
                dataKey="detected_threats"
                name="Threats"
                stroke="#F43F5E"
                strokeWidth={2}
                dot={{ r: 3 }}
              />
            </LineChart>
          </ResponsiveContainer>
        </div>
      </div>
    </div>
  );
}
