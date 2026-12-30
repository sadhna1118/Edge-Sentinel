"use client";

import { useState } from "react";
import { AlertTriangle, CheckCircle2, Database, Play, ShieldAlert, ArrowRight } from "lucide-react";
import { apiFetch } from "@/lib/api";
import type {
  DatasetMeta,
  ScenarioMeta,
  ScenarioRunResult,
  ScenarioRunSummary,
  UserPublic,
} from "@/lib/types";

export function ScenarioStudio({
  scenarios,
  datasets,
  recentRuns,
  user,
  onAfterRun,
  onInspectIncident,
}: {
  scenarios: ScenarioMeta[];
  datasets: DatasetMeta[];
  recentRuns: ScenarioRunSummary[];
  user: UserPublic;
  onAfterRun: () => Promise<void>;
  onInspectIncident: (incidentId: string) => void;
}) {
  const [runningId, setRunningId] = useState<string | null>(null);
  const [lastResult, setLastResult] = useState<ScenarioRunResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  const canRun = user.role !== "AUDITOR";
  const attacks = scenarios.filter((s) => s.category === "attack");
  const legits = scenarios.filter((s) => s.category === "legitimate");

  async function runScenario(scenarioId: string) {
    setRunningId(scenarioId);
    setError(null);
    try {
      const res = await apiFetch<ScenarioRunResult>(`/api/v1/scenarios/${scenarioId}/run`, {
        method: "POST",
      });
      setLastResult(res);
      await onAfterRun();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to run scenario");
    } finally {
      setRunningId(null);
    }
  }

  async function replayDataset(datasetId: string) {
    setRunningId(datasetId);
    setError(null);
    try {
      const res = await apiFetch<ScenarioRunResult>("/api/v1/datasets/replay", {
        method: "POST",
        body: JSON.stringify({ dataset_id: datasetId }),
      });
      setLastResult(res);
      await onAfterRun();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Dataset replay failed");
    } finally {
      setRunningId(null);
    }
  }

  return (
    <div className="space-y-6">
      {!canRun && (
        <div className="rounded-xl border border-amber-500/40 bg-amber-500/10 px-4 py-3 text-xs text-amber-300">
          Auditor role is read-only — scenario execution and dataset replay are disabled.
        </div>
      )}

      {error && (
        <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 px-4 py-3 text-xs text-rose-300">
          {error}
        </div>
      )}

      {/* Instant Verdict Banner */}
      {lastResult && (
        <div
          className={`rounded-xl border p-4 flex flex-wrap items-center justify-between gap-4 ${
            lastResult.verdict === "SUPPRESSED_CLEANLY"
              ? "border-[#00d293]/60 bg-[#00d293]/10"
              : "border-rose-500/60 bg-rose-500/10"
          }`}
        >
          <div className="flex items-start gap-3">
            {lastResult.verdict === "SUPPRESSED_CLEANLY" ? (
              <CheckCircle2 className="h-5 w-5 text-[#00d293] shrink-0 mt-0.5" />
            ) : (
              <ShieldAlert className="h-5 w-5 text-rose-400 shrink-0 mt-0.5" />
            )}
            <div>
              <p className="text-xs font-mono font-bold uppercase text-white">
                {lastResult.scenario?.scenario_id || lastResult.dataset_id} · VERDICT: {lastResult.verdict}
              </p>
              <p className="text-xs text-[#cbd5e1] mt-0.5">
                {lastResult.events_ingested} normalized events · Confidence:{" "}
                <span className="font-mono font-bold">{lastResult.evaluation.confidence_score.toFixed(1)}/100</span> ·{" "}
                {lastResult.evaluation.evidence_summary}
              </p>
            </div>
          </div>
          {lastResult.incident && (
            <button
              type="button"
              onClick={() => onInspectIncident(lastResult.incident!.incident_id)}
              className="inline-flex items-center gap-1.5 rounded-lg bg-[#00d293] px-3.5 py-2 text-xs font-bold text-[#041410] hover:bg-[#00e4a0]"
            >
              Inspect {lastResult.incident.incident_id} <ArrowRight className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      )}

      {/* 10 Attack Scenarios */}
      <section>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-bold uppercase tracking-wider text-rose-300 flex items-center gap-2">
            <AlertTriangle className="h-4 w-4" /> 10 Zero-Day Attack Scenarios (Sandboxed Lab Telemetry)
          </h2>
          <span className="text-[11px] text-[#6d85a1]">RFC 5737 synthetic IPs only</span>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-5">
          {attacks.map((s) => (
            <div key={s.scenario_id} className="flex flex-col justify-between rounded-xl border border-[#1e3148] bg-[#0b1624] p-3.5 hover:border-rose-500/40 transition">
              <div>
                <div className="flex items-center justify-between mb-1">
                  <span className="font-mono text-[11px] font-bold text-rose-400">{s.scenario_id}</span>
                  <span className="font-mono text-[10px] text-[#6d85a1]">{s.device_id}</span>
                </div>
                <p className="text-xs font-semibold text-white leading-snug">{s.name}</p>
                <p className="mt-1 text-[11px] text-[#8ca3ba] line-clamp-2">{s.description}</p>
              </div>
              <button
                type="button"
                disabled={!canRun || runningId !== null}
                onClick={() => runScenario(s.scenario_id)}
                className="mt-3 w-full inline-flex items-center justify-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 py-1.5 text-[11px] font-semibold text-rose-200 hover:bg-rose-500/20 disabled:opacity-45"
              >
                <Play className="h-3 w-3" />
                {runningId === s.scenario_id ? "Injecting..." : "Launch"}
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* 10 Legitimate Admin Scenarios */}
      <section>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-bold uppercase tracking-wider text-[#00d293] flex items-center gap-2">
            <CheckCircle2 className="h-4 w-4" /> 10 Legitimate-but-Unusual Admin Scenarios (Ticket-Aware Suppression)
          </h2>
          <span className="text-[11px] text-[#6d85a1]">Expected verdict: SUPPRESSED_CLEANLY</span>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-5">
          {legits.map((s) => (
            <div key={s.scenario_id} className="flex flex-col justify-between rounded-xl border border-[#1e3148] bg-[#0b1624] p-3.5 hover:border-[#00d293]/40 transition">
              <div>
                <div className="flex items-center justify-between mb-1">
                  <span className="font-mono text-[11px] font-bold text-[#00d293]">{s.scenario_id}</span>
                  <span className="font-mono text-[10px] text-[#6d85a1]">{s.device_id}</span>
                </div>
                <p className="text-xs font-semibold text-white leading-snug">{s.name}</p>
                <p className="mt-1 text-[11px] text-[#8ca3ba] line-clamp-2">{s.description}</p>
              </div>
              <button
                type="button"
                disabled={!canRun || runningId !== null}
                onClick={() => runScenario(s.scenario_id)}
                className="mt-3 w-full inline-flex items-center justify-center gap-1.5 rounded-lg border border-[#00d293]/40 bg-[#00d293]/10 py-1.5 text-[11px] font-semibold text-[#00d293] hover:bg-[#00d293]/20 disabled:opacity-45"
              >
                <Play className="h-3 w-3" />
                {runningId === s.scenario_id ? "Simulating..." : "Simulate"}
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Public Dataset Capture Replay */}
      <section>
        <div className="mb-3">
          <h2 className="text-sm font-bold uppercase tracking-wider text-sky-300 flex items-center gap-2">
            <Database className="h-4 w-4" /> Public Dataset Capture Replay (Bundled Anonymized Samples)
          </h2>
        </div>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-3">
          {datasets.map((ds) => (
            <div key={ds.dataset_id} className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4 flex items-center justify-between gap-3">
              <div className="min-w-0">
                <p className="text-xs font-mono font-bold text-sky-300">{ds.dataset_id}</p>
                <p className="text-xs font-semibold text-white truncate">{ds.name}</p>
                <p className="text-[11px] text-[#6d85a1]">{ds.format} · {ds.records} events</p>
              </div>
              <button
                type="button"
                disabled={!canRun || runningId !== null}
                onClick={() => replayDataset(ds.dataset_id)}
                className="shrink-0 inline-flex items-center gap-1.5 rounded-lg border border-sky-500/40 bg-sky-500/10 px-3 py-1.5 text-xs font-semibold text-sky-200 hover:bg-sky-500/20 disabled:opacity-45"
              >
                <Play className="h-3 w-3" />
                {runningId === ds.dataset_id ? "..." : "Replay"}
              </button>
            </div>
          ))}
        </div>
      </section>

      {/* Recent Runs */}
      {recentRuns.length > 0 && (
        <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] overflow-hidden">
          <div className="border-b border-[#1e3148] px-4 py-2.5 text-xs font-semibold uppercase tracking-wider text-[#cbd5e1]">
            Recent Studio Runs
          </div>
          <div className="max-h-56 overflow-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-[#0d1a2b] text-[10px] uppercase text-[#6d85a1]">
                <tr>
                  <th className="px-4 py-2">Scenario</th>
                  <th className="px-3 py-2">Verdict</th>
                  <th className="px-3 py-2">Events</th>
                  <th className="px-3 py-2">Confidence</th>
                  <th className="px-4 py-2 text-right">Incident</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#152436]">
                {recentRuns.map((r) => (
                  <tr key={r.run_id} className="hover:bg-[#101f32]">
                    <td className="px-4 py-2 font-mono text-white">{r.scenario_id} · {r.name}</td>
                    <td className="px-3 py-2 font-mono text-[11px]">{r.verdict}</td>
                    <td className="px-3 py-2 font-mono text-[#8ca3ba]">{r.events_ingested}</td>
                    <td className="px-3 py-2 font-mono text-[#00d293]">{r.confidence_score?.toFixed(1) ?? "—"}</td>
                    <td className="px-4 py-2 text-right">
                      {r.incident_id ? (
                        <button
                          type="button"
                          onClick={() => onInspectIncident(r.incident_id!)}
                          className="font-mono text-sky-300 underline hover:text-sky-200"
                        >
                          {r.incident_id}
                        </button>
                      ) : (
                        <span className="text-[#556b84]">none</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
