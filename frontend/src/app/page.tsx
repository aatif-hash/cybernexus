"use client";

import { useEffect, useState } from "react";
import { Shield, Lock, Activity, Terminal } from "lucide-react";

const API_BASE = process.env.NEXT_PUBLIC_API_URL ?? "http://localhost:8000";

const MODULES = [
  "01. Global Security Command Center",
  "02. Threat Intelligence & IOC Explorer",
  "03. Network Security Monitor",
  "04. Vulnerability Intelligence & CVSS Lab",
  "05. AI Security & Log Analyzer",
  "06. Incident Response Center",
  "07. Attack Surface & Asset Inventory",
  "08. Threat Hunting & Detection Rules",
  "09. Modern Cryptography Lab",
  "10. Hashing, HMAC & Integrity Lab",
  "11. Post-Quantum Cryptography Lab",
  "12. JWT, PKI & Certificate Inspector",
  "13. Cryptographic Protocol Analyzer",
  "14. Cryptographic Benchmark Studio",
  "15. Security Research Workspace",
  "16. AI Research Assistant",
  "17. Security Knowledge Hub",
  "18. Administration, Reports & Integrations",
];

type Overview = {
  status: string;
  timestamp: string;
  modules_total: number;
  milestone: string;
};

export default function HomePage() {
  const [overview, setOverview] = useState<Overview | null>(null);
  const [apiError, setApiError] = useState<string | null>(null);
  const [hashInput, setHashInput] = useState("CYBERNEXUS-M02");
  const [hashOut, setHashOut] = useState<string>("");

  useEffect(() => {
    fetch(`${API_BASE}/api/v1/dashboard/overview`)
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json();
      })
      .then((data: Overview) => setOverview(data))
      .catch(() => setApiError("Backend offline — start FastAPI on port 8000"));
  }, []);

  async function runBackendHash() {
    setHashOut("Computing via FastAPI...");
    try {
      const res = await fetch(`${API_BASE}/api/v1/crypto/hash`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: hashInput }),
      });
      const data = await res.json();
      setHashOut(data.sha256_hex ?? JSON.stringify(data));
    } catch {
      setHashOut("Backend unreachable — verify NEXT_PUBLIC_API_URL");
    }
  }

  return (
    <main className="min-h-screen flex flex-col lg:flex-row">
      <aside className="w-full lg:w-72 bg-cx-panel border-b lg:border-b-0 lg:border-r border-cx-cyan/20 p-4">
        <div className="flex items-center gap-2 mb-4">
          <Shield className="w-5 h-5 text-cx-cyan" />
          <div>
            <h1 className="font-bold tracking-wider text-sm">CYBERNEXUS</h1>
            <p className="text-[10px] font-mono text-cx-cyan">MILESTONE 02 · NEXT.JS</p>
          </div>
        </div>
        <ul className="space-y-1 text-xs max-h-64 lg:max-h-[78vh] overflow-y-auto pr-1">
          {MODULES.map((m) => (
            <li
              key={m}
              className="px-2.5 py-1.5 rounded bg-cx-card/40 border border-transparent hover:border-cx-cyan/30 text-slate-200 truncate"
            >
              {m}
            </li>
          ))}
        </ul>
      </aside>

      <section className="flex-1 p-6 space-y-5 max-w-5xl">
        <header className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-xl font-bold text-white">Command Center Shell</h2>
            <p className="text-xs text-slate-400">
              Connected to FastAPI backend ({API_BASE})
            </p>
          </div>
          <span
            className={`px-3 py-1 rounded-full text-xs font-mono border ${
              overview
                ? "bg-cx-success/15 text-cx-success border-cx-success/40"
                : "bg-cx-warning/15 text-cx-warning border-cx-warning/40"
            }`}
          >
            {overview ? "API ONLINE" : "BACKEND OFFLINE"}
          </span>
        </header>

        <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="rounded-xl bg-cx-card/70 border border-cx-cyan/20 p-4">
            <Activity className="w-4 h-4 text-cx-cyan mb-2" />
            <div className="text-[11px] font-mono text-slate-400">MODULES</div>
            <div className="text-2xl font-bold font-mono text-white">
              {overview?.modules_total ?? 18}
            </div>
          </div>
          <div className="rounded-xl bg-cx-card/70 border border-cx-cyan/20 p-4">
            <Terminal className="w-4 h-4 text-cx-blue mb-2" />
            <div className="text-[11px] font-mono text-slate-400">MILESTONE</div>
            <div className="text-lg font-bold font-mono text-cx-cyan">
              {overview?.milestone ?? "02-frontend-crypto-api"}
            </div>
          </div>
          <div className="rounded-xl bg-cx-card/70 border border-cx-cyan/20 p-4">
            <Lock className="w-4 h-4 text-cx-pqc mb-2" />
            <div className="text-[11px] font-mono text-slate-400">CRYPTO API</div>
            <div className="text-sm font-mono text-slate-200 mt-1">
              POST /api/v1/crypto/hash
            </div>
          </div>
        </div>

        {apiError && (
          <div className="rounded-lg bg-cx-warning/10 border border-cx-warning/30 px-4 py-2.5 text-xs text-cx-warning font-mono">
            {apiError}
          </div>
        )}

        <div className="rounded-xl bg-cx-panel border border-cx-cyan/25 p-5 space-y-3">
          <h3 className="text-sm font-semibold text-white">
            Live Backend SHA-256 Test
          </h3>
          <div className="flex flex-col sm:flex-row gap-2">
            <input
              value={hashInput}
              onChange={(e) => setHashInput(e.target.value)}
              className="flex-1 rounded-lg bg-cx-bg border border-cx-cyan/30 px-3 py-2 text-xs font-mono text-white focus:outline-none focus:border-cx-cyan"
            />
            <button
              onClick={runBackendHash}
              className="px-4 py-2 rounded-lg bg-cx-blue hover:bg-cx-cyan hover:text-cx-bg text-xs font-semibold transition"
            >
              Hash via FastAPI
            </button>
          </div>
          {hashOut && (
            <div className="rounded-lg bg-cx-bg border border-slate-800 p-3 font-mono text-[11px] text-cx-cyan break-all">
              {hashOut}
            </div>
          )}
        </div>
      </section>
    </main>
  );
}
