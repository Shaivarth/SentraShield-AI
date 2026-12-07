import React, { useState } from "react";
import { useNavigate } from "react-router-dom";
import { Lock, Shield, User } from "lucide-react";
import { useAuth } from "../context/AuthContext";

export default function LoginPage() {
  const { login, register, loading } = useAuth();
  const navigate = useNavigate();

  const [mode, setMode] = useState("login");
  const [username, setUsername] = useState("admin");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("Admin@123");
  const [role, setRole] = useState("analyst");
  const [error, setError] = useState("");

  const handleSubmit = async (e) => {
    e.preventDefault();
    setError("");
    try {
      if (mode === "login") {
        await login(username, password);
      } else {
        await register(username, email, password, role);
      }
      navigate("/");
    } catch (err) {
      setError(err.response?.data?.detail || "Authentication failed.");
    }
  };

  const fillDemo = (u, p) => {
    setMode("login");
    setUsername(u);
    setPassword(p);
    setError("");
  };

  return (
    <div className="min-h-screen bg-soc-bg flex items-center justify-center p-4">
      <div className="w-full max-w-md bg-soc-card border border-soc-border rounded-2xl p-7 shadow-2xl shadow-black/50">
        <div className="flex items-center gap-3 mb-6">
          <div className="p-2.5 rounded-xl bg-cyan-500/15 border border-cyan-500/30">
            <Shield className="w-7 h-7 text-cyan-400" />
          </div>
          <div>
            <h1 className="text-xl font-bold text-slate-100">SentraShield AI</h1>
            <p className="text-xs text-cyan-400 font-mono">
              CYBER THREAT DETECTION &amp; PREVENTION
            </p>
          </div>
        </div>

        <div className="grid grid-cols-2 bg-soc-surface rounded-lg p-1 mb-5 border border-soc-border">
          <button
            type="button"
            onClick={() => {
              setMode("login");
              setError("");
            }}
            className={`py-2 text-xs font-semibold rounded-md transition ${
              mode === "login"
                ? "bg-cyan-500 text-slate-950"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Sign In
          </button>
          <button
            type="button"
            onClick={() => {
              setMode("register");
              setUsername("");
              setPassword("");
              setError("");
            }}
            className={`py-2 text-xs font-semibold rounded-md transition ${
              mode === "register"
                ? "bg-cyan-500 text-slate-950"
                : "text-slate-400 hover:text-slate-200"
            }`}
          >
            Register
          </button>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Username</label>
            <div className="relative">
              <User className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-soc-surface border border-soc-border text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
                placeholder="admin"
              />
            </div>
          </div>

          {mode === "register" && (
            <>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">Email</label>
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  className="w-full px-3 py-2.5 rounded-lg bg-soc-surface border border-soc-border text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
                  placeholder="analyst@sentrashield.ai"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">RBAC Role</label>
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="w-full px-3 py-2.5 rounded-lg bg-soc-surface border border-soc-border text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
                >
                  <option value="analyst">Analyst (Read + Scan + Simulate)</option>
                  <option value="viewer">Viewer (Read-Only SOC)</option>
                </select>
              </div>
            </>
          )}

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5">Password</label>
            <div className="relative">
              <Lock className="w-4 h-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="w-full pl-9 pr-3 py-2.5 rounded-lg bg-soc-surface border border-soc-border text-sm text-slate-100 focus:outline-none focus:border-cyan-400"
                placeholder="••••••••"
              />
            </div>
          </div>

          {error && (
            <div className="p-3 rounded-lg bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs">
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full py-2.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 font-semibold text-sm transition"
          >
            {loading ? "Authenticating..." : mode === "login" ? "Access SOC Console" : "Create Account"}
          </button>
        </form>

        <div className="mt-6 pt-5 border-t border-soc-border">
          <p className="text-[11px] text-slate-400 mb-2 font-medium">
            Quick Demo Accounts (Seeded):
          </p>
          <div className="flex flex-wrap gap-2">
            <button
              type="button"
              onClick={() => fillDemo("admin", "Admin@123")}
              className="text-[11px] font-mono px-2.5 py-1 rounded bg-soc-surface border border-soc-border text-cyan-300 hover:border-cyan-400"
            >
              admin / Admin@123
            </button>
            <button
              type="button"
              onClick={() => fillDemo("analyst", "Analyst@123")}
              className="text-[11px] font-mono px-2.5 py-1 rounded bg-soc-surface border border-soc-border text-emerald-300 hover:border-emerald-400"
            >
              analyst / Analyst@123
            </button>
            <button
              type="button"
              onClick={() => fillDemo("viewer", "Viewer@123")}
              className="text-[11px] font-mono px-2.5 py-1 rounded bg-soc-surface border border-soc-border text-slate-300 hover:border-slate-400"
            >
              viewer / Viewer@123
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
