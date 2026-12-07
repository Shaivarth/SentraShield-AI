import React from "react";

function getGaugeColor(score) {
  if (score <= 0.25) return "#10B981";
  if (score <= 0.5) return "#F59E0B";
  if (score <= 0.75) return "#F97316";
  return "#F43F5E";
}

export default function RiskGauge({ score = 0, level = "Low" }) {
  const clamped = Math.max(0, Math.min(1, Number(score) || 0));
  const color = getGaugeColor(clamped);
  const radius = 58;
  const circumference = Math.PI * radius;
  const dashOffset = circumference * (1 - clamped);

  return (
    <div className="flex flex-col items-center justify-center">
      <svg viewBox="0 0 150 92" className="w-40 h-24 overflow-visible">
        <path
          d="M 17 78 A 58 58 0 0 1 133 78"
          fill="none"
          stroke="#1E293B"
          strokeWidth="12"
          strokeLinecap="round"
        />
        <path
          d="M 17 78 A 58 58 0 0 1 133 78"
          fill="none"
          stroke={color}
          strokeWidth="12"
          strokeLinecap="round"
          strokeDasharray={circumference}
          strokeDashoffset={dashOffset}
          style={{ transition: "stroke-dashoffset 0.5s ease, stroke 0.3s ease" }}
        />
        <text
          x="75"
          y="64"
          textAnchor="middle"
          className="fill-slate-100 font-mono text-2xl font-bold"
          style={{ fontSize: "22px" }}
        >
          {clamped.toFixed(2)}
        </text>
        <text
          x="75"
          y="82"
          textAnchor="middle"
          style={{ fontSize: "10px", fill: color, fontWeight: 600 }}
        >
          {level.toUpperCase()} RISK
        </text>
      </svg>
    </div>
  );
}
