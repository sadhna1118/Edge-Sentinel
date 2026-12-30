"use client";

import { useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { Download, Play, BarChart3 } from "lucide-react";
import { apiFetch, downloadAuthenticatedFile } from "@/lib/api";
import type { LofoResults, UserPublic } from "@/lib/types";

export function LofoBenchmarkLab({
  lofo,
  user,
  onUpdated,
}: {
  lofo: LofoResults | null;
  user: UserPublic;
  onUpdated: (res: LofoResults) => void;
}) {
  const [running, setRunning] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const canRun = user.role !== "AUDITOR";

  async function runLive() {
    setRunning(true);
    setError(null);
    try {
      const res = await apiFetch<LofoResults>("/api/v1/lofo/run", {
        method: "POST",
        body: JSON.stringify({ trials_per_scenario: 5, seed: 42 }),
      });
      onUpdated(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : "LOFO evaluation failed");
    } finally {
      setRunning(false);
    }
  }

  async function handleExport(fmt: "csv" | "json") {
    try {
      await downloadAuthenticatedFile(`/api/v1/lofo/export?format=${fmt}`, `edgesentinel-lofo.${fmt}`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Export failed");
    }
  }

  const macroChart = lofo
    ? [
        {
          metric: "Recall %",
          EdgeSentinel: lofo.summary.edgesentinel.recall,
          Suricata: lofo.summary.suricata.recall,
          IsolationForest: lofo.summary.isolation_forest.recall,
        },
        {
          metric: "Precision %",
          EdgeSentinel: lofo.summary.edgesentinel.precision,
          Suricata: lofo.summary.suricata.precision,
          IsolationForest: lofo.summary.isolation_forest.precision,
        },
        {
          metric: "F1-Score %",
          EdgeSentinel: lofo.summary.edgesentinel.f1_score,
          Suricata: lofo.summary.suricata.f1_score,
          IsolationForest: lofo.summary.isolation_forest.f1_score,
        },
        {
          metric: "FPR % (lower=better)",
          EdgeSentinel: lofo.summary.edgesentinel.fpr,
          Suricata: lofo.summary.suricata.fpr,
          IsolationForest: lofo.summary.isolation_forest.fpr,
        },
      ]
    : [];

  const familyChart = lofo
    ? lofo.per_family.map((f) => ({
        family: f.scenario_id,
        EdgeSentinel: f.edgesentinel.f1_score,
        Suricata: f.suricata.f1_score,
        IsolationForest: f.isolation_forest.f1_score,
      }))
    : [];

  return (
    <div className="space-y-6">
      {/* Control Banner */}
      <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-5 flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-base font-bold text-white flex items-center gap-2">
            <BarChart3 className="h-5 w-5 text-[#00d293]" />
            Leave-One-Attack-Family-Out (LOFO) Zero-Day Benchmark
          </h2>
          <p className="mt-1 text-xs text-[#8ca3ba]">
            Each fold trains strictly on 9 families + benign admin work, then evaluates on the completely unseen held-out attack family + all 10 legitimate scenarios.
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2.5">
          <button
            type="button"
            disabled={!canRun || running}
            onClick={runLive}
            className="inline-flex items-center gap-2 rounded-lg bg-[#00d293] px-4 py-2 text-xs font-bold text-[#041410] hover:bg-[#00e4a0] disabled:opacity-45"
          >
            <Play className="h-3.5 w-3.5" />
            {running ? "Running 10-Fold LOFO..." : "Run Live LOFO Evaluation"}
          </button>
          <button
            type="button"
            disabled={!lofo}
            onClick={() => handleExport("csv")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#1e3148] bg-[#08121f] px-3 py-2 text-xs font-semibold text-[#cbd5e1] hover:border-[#00d293]/50 disabled:opacity-45"
          >
            <Download className="h-3.5 w-3.5" /> CSV
          </button>
          <button
            type="button"
            disabled={!lofo}
            onClick={() => handleExport("json")}
            className="inline-flex items-center gap-1.5 rounded-lg border border-[#1e3148] bg-[#08121f] px-3 py-2 text-xs font-semibold text-[#cbd5e1] hover:border-[#00d293]/50 disabled:opacity-45"
          >
            <Download className="h-3.5 w-3.5" /> JSON
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {lofo && (
        <>
          {/* Summary KPI cards */}
          <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
            <div className="rounded-xl border border-[#00d293]/40 bg-[#00d293]/5 p-4">
              <p className="text-[11px] text-[#8ca3ba]">EdgeSentinel F1-Score</p>
              <p className="mt-1 text-2xl font-bold font-mono text-[#00d293]">{lofo.summary.edgesentinel.f1_score}%</p>
              <p className="text-[10px] text-[#6d85a1]">vs {lofo.summary.suricata.f1_score}% Suricata</p>
            </div>
            <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4">
              <p className="text-[11px] text-[#8ca3ba]">Unseen Zero-Day Recall</p>
              <p className="mt-1 text-2xl font-bold font-mono text-white">{lofo.summary.edgesentinel.recall}%</p>
              <p className="text-[10px] text-[#6d85a1]">vs {lofo.summary.suricata.recall}% Suricata</p>
            </div>
            <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4">
              <p className="text-[11px] text-[#8ca3ba]">False Positive Rate</p>
              <p className="mt-1 text-2xl font-bold font-mono text-[#00d293]">{lofo.summary.edgesentinel.fpr}%</p>
              <p className="text-[10px] text-[#6d85a1]">vs {lofo.summary.isolation_forest.fpr}% IsolationForest</p>
            </div>
            <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4">
              <p className="text-[11px] text-[#8ca3ba]">ROC-AUC / MTTD</p>
              <p className="mt-1 text-2xl font-bold font-mono text-white">{lofo.summary.edgesentinel.roc_auc}</p>
              <p className="text-[10px] text-[#6d85a1]">MTTD: {lofo.summary.edgesentinel.mttd_seconds}s</p>
            </div>
            <div className="rounded-xl border border-[#f5a623]/40 bg-[#f5a623]/5 p-4">
              <p className="text-[11px] text-[#8ca3ba]">Alert Noise Reduction</p>
              <p className="mt-1 text-2xl font-bold font-mono text-[#f5a623]">
                {lofo.summary.alert_reduction_vs_isolation_forest_pct}%
              </p>
              <p className="text-[10px] text-[#6d85a1]">vs IsolationForest FPs ({lofo.duration_ms}ms run)</p>
            </div>
          </div>

          {/* Charts */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-white mb-4">
                Macro Metrics Comparison (10 Folds)
              </h3>
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={macroChart}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1b2f47" />
                    <XAxis dataKey="metric" stroke="#8ca3ba" fontSize={11} />
                    <YAxis stroke="#8ca3ba" fontSize={11} domain={[0, 100]} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1624",
                        borderColor: "#1e3148",
                        borderRadius: "8px",
                        fontSize: "12px",
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: "11px" }} />
                    <Bar dataKey="EdgeSentinel" fill="#00d293" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="Suricata" fill="#f5a623" radius={[4, 4, 0, 0]} />
                    <Bar dataKey="IsolationForest" fill="#38bdf8" radius={[4, 4, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-white mb-4">
                Per-Held-Out-Family F1-Score (%)
              </h3>
              <div className="h-72">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={familyChart}>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1b2f47" />
                    <XAxis dataKey="family" stroke="#8ca3ba" fontSize={11} />
                    <YAxis stroke="#8ca3ba" fontSize={11} domain={[0, 100]} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0b1624",
                        borderColor: "#1e3148",
                        borderRadius: "8px",
                        fontSize: "12px",
                      }}
                    />
                    <Legend wrapperStyle={{ fontSize: "11px" }} />
                    <Bar dataKey="EdgeSentinel" fill="#00d293" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="Suricata" fill="#f5a623" radius={[3, 3, 0, 0]} />
                    <Bar dataKey="IsolationForest" fill="#38bdf8" radius={[3, 3, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Per-Family Table */}
          <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] overflow-hidden">
            <div className="border-b border-[#1e3148] px-4 py-3 text-xs font-bold uppercase tracking-wider text-white">
              Per-Family Zero-Day Breakdown ({lofo.run_id})
            </div>
            <div className="overflow-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-[#0d1a2b] text-[10px] uppercase text-[#6d85a1] border-b border-[#1e3148]">
                  <tr>
                    <th className="px-4 py-2.5">Held-Out Family</th>
                    <th className="px-3 py-2.5">ES Recall</th>
                    <th className="px-3 py-2.5">ES Precision</th>
                    <th className="px-3 py-2.5">ES F1</th>
                    <th className="px-3 py-2.5">ES FPR</th>
                    <th className="px-3 py-2.5">ES AUC</th>
                    <th className="px-3 py-2.5">Suricata F1</th>
                    <th className="px-4 py-2.5">IForest F1</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#152436]">
                  {lofo.per_family.map((row) => (
                    <tr key={row.scenario_id} className="hover:bg-[#101f32]">
                      <td className="px-4 py-2 font-medium text-white">
                        <span className="font-mono text-[#00d293] mr-2">{row.scenario_id}</span>
                        {row.name}
                      </td>
                      <td className="px-3 py-2 font-mono text-white">{row.edgesentinel.recall}%</td>
                      <td className="px-3 py-2 font-mono text-[#cbd5e1]">{row.edgesentinel.precision}%</td>
                      <td className="px-3 py-2 font-mono font-bold text-[#00d293]">{row.edgesentinel.f1_score}%</td>
                      <td className="px-3 py-2 font-mono text-[#cbd5e1]">{row.edgesentinel.fpr}%</td>
                      <td className="px-3 py-2 font-mono text-sky-300">{row.edgesentinel.roc_auc}</td>
                      <td className="px-3 py-2 font-mono text-[#f5a623]">{row.suricata.f1_score}%</td>
                      <td className="px-4 py-2 font-mono text-sky-300">{row.isolation_forest.f1_score}%</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </>
      )}
    </div>
  );
}
