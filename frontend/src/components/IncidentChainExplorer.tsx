"use client";

import { useEffect, useMemo, useState } from "react";
import {
  Background,
  Controls,
  Handle,
  MarkerType,
  Position,
  ReactFlow,
  type Edge,
  type Node,
  type NodeProps,
} from "@xyflow/react";
import { AlertOctagon, CheckCircle2, RotateCcw, ShieldAlert, ShieldCheck, Play, Sparkles } from "lucide-react";
import { DiffViewer } from "./DiffViewer";
import { apiFetch } from "@/lib/api";
import type { ContainmentActionItem, IncidentItem, UserPublic } from "@/lib/types";

const ALLOW_LISTED_ACTIONS = [
  "CLOSE_ROGUE_TUNNEL",
  "ROLLBACK_CONFIG",
  "TERMINATE_ADMIN_SESSION",
  "REVERT_ROUTE_UPDATE",
];

const PLANE_COLOR: Record<string, { border: string; badge: string }> = {
  auth: { border: "border-sky-400/60", badge: "bg-sky-500/20 text-sky-300" },
  config: { border: "border-amber-400/70", badge: "bg-amber-500/20 text-amber-300" },
  tunnel: { border: "border-purple-400/70", badge: "bg-purple-500/20 text-purple-300" },
  routing: { border: "border-orange-400/70", badge: "bg-orange-500/20 text-orange-300" },
  flow: { border: "border-emerald-400/70", badge: "bg-emerald-500/20 text-emerald-300" },
};

function EvidenceNodeCard({ data, selected }: NodeProps) {
  const d = data as {
    step: number;
    plane: string;
    event_type: string;
    device_id: string;
    actor_id: string;
    timestamp: string;
    anomaly_score: number;
    ticket_status: string;
    summary: string;
  };
  const style = PLANE_COLOR[d.plane] || PLANE_COLOR.auth;
  const isViol = d.ticket_status === "scope_violation";

  return (
    <div
      className={`w-[225px] rounded-xl border-2 bg-[#0d1a2b] p-3 shadow-lg transition ${
        isViol ? "border-rose-500" : selected ? "border-[#00d293] shadow-[#00d293]/20" : style.border
      }`}
    >
      <Handle type="target" position={Position.Left} className="!bg-[#00d293] !h-2.5 !w-2.5" />
      <div className="flex items-center justify-between gap-1 mb-1.5">
        <span className={`rounded px-1.5 py-0.5 text-[10px] font-mono uppercase font-semibold ${style.badge}`}>
          {d.step}. {d.plane}
        </span>
        <span
          className={`text-[11px] font-mono font-bold ${
            d.anomaly_score >= 65 ? "text-rose-400" : d.anomaly_score >= 35 ? "text-[#f5a623]" : "text-[#00d293]"
          }`}
        >
          {d.anomaly_score.toFixed(0)}/100
        </span>
      </div>
      <p className="text-[11.5px] font-semibold text-white leading-tight line-clamp-2">{d.summary}</p>
      <div className="mt-2 flex items-center justify-between text-[10px] font-mono text-[#7c95b1]">
        <span>{d.device_id}</span>
        <span>{d.actor_id}</span>
      </div>
      {isViol && (
        <div className="mt-1.5 rounded bg-rose-500/20 px-1.5 py-0.5 text-[9px] font-bold text-rose-300 text-center">
          TICKET SCOPE VIOLATION
        </div>
      )}
      <Handle type="source" position={Position.Right} className="!bg-[#00d293] !h-2.5 !w-2.5" />
    </div>
  );
}

const nodeTypes = { evidenceNode: EvidenceNodeCard };

export function IncidentChainExplorer({
  incidents,
  selectedIncidentId,
  onSelectIncident,
  user,
  onRefresh,
  onGoToScenarios,
}: {
  incidents: IncidentItem[];
  selectedIncidentId: string | null;
  onSelectIncident: (id: string) => void;
  user: UserPublic;
  onRefresh: () => Promise<void>;
  onGoToScenarios: () => void;
}) {
  const [detail, setDetail] = useState<IncidentItem | null>(null);
  const [chosenAction, setChosenAction] = useState("ROLLBACK_CONFIG");
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<{ kind: "ok" | "err"; text: string } | null>(null);

  const canRespond = user.role === "ADMIN" || user.role === "RESPONDER";

  const activeId = selectedIncidentId || (incidents[0]?.incident_id ?? null);

  useEffect(() => {
    if (!activeId) {
      setDetail(null);
      return;
    }
    let cancelled = false;
    apiFetch<IncidentItem>(`/api/v1/incidents/${activeId}`)
      .then((res) => {
        if (!cancelled) {
          setDetail(res);
          setChosenAction(res.recommended_action || "ROLLBACK_CONFIG");
          setSelectedNodeId(res.evidence_chain?.[0]?.event_id || null);
        }
      })
      .catch(() => {
        if (!cancelled) setDetail(null);
      });
    return () => {
      cancelled = true;
    };
  }, [activeId, incidents]);

  const rfNodes: Node[] = useMemo(() => {
    if (!detail?.graph?.nodes) return [];
    return detail.graph.nodes.map((n) => ({
      id: n.id,
      type: "evidenceNode",
      position: n.position,
      data: n.data,
    }));
  }, [detail]);

  const rfEdges: Edge[] = useMemo(() => {
    if (!detail?.graph?.edges) return [];
    return detail.graph.edges.map((e) => ({
      id: e.id,
      source: e.source,
      target: e.target,
      label: e.label,
      animated: Boolean(e.animated),
      style: { stroke: "#00d293", strokeWidth: 2 },
      markerEnd: { type: MarkerType.ArrowClosed, color: "#00d293" },
    }));
  }, [detail]);

  const selectedEvidence = detail?.evidence_chain.find((ev) => ev.event_id === selectedNodeId) || null;
  const actions: ContainmentActionItem[] = detail?.actions || [];
  const latestAction = actions[0] || null;

  async function handleExecute() {
    if (!detail) return;
    setBusy(true);
    setFeedback(null);
    try {
      const act = await apiFetch<ContainmentActionItem>("/api/v1/response/execute", {
        method: "POST",
        body: JSON.stringify({
          incident_id: detail.incident_id,
          action_type: chosenAction,
          params: detail.recommended_action_params || {},
        }),
      });
      setFeedback({
        kind: "ok",
        text: `Executed ${act.action_type}. Pre-action snapshot ${act.pre_snapshot_id} saved (SHA-256: ${act.pre_action_sha256.slice(0, 12)}...).`,
      });
      await onRefresh();
    } catch (err) {
      setFeedback({ kind: "err", text: err instanceof Error ? err.message : "Containment failed" });
    } finally {
      setBusy(false);
    }
  }

  async function handleUndo(actionId: string) {
    setBusy(true);
    setFeedback(null);
    try {
      const undone = await apiFetch<ContainmentActionItem>(`/api/v1/response/${actionId}/undo`, {
        method: "POST",
      });
      setFeedback({
        kind: undone.sha256_verified ? "ok" : "err",
        text: undone.sha256_verified
          ? `One-Step Undo complete! SHA-256 State Verified (${undone.restored_sha256?.slice(0, 16)}... === pre_action_sha256).`
          : "Warning: restored SHA-256 hash mismatch!",
      });
      await onRefresh();
    } catch (err) {
      setFeedback({ kind: "err", text: err instanceof Error ? err.message : "Undo failed" });
    } finally {
      setBusy(false);
    }
  }

  if (!incidents.length) {
    return (
      <div className="rounded-2xl border border-[#1e3148] bg-[#0b1624] p-12 text-center">
        <ShieldCheck className="mx-auto h-12 w-12 text-[#00d293]/70 mb-4" />
        <h2 className="text-lg font-bold text-white">No Correlated Incidents Yet</h2>
        <p className="mt-2 text-sm text-[#8ca3ba] max-w-md mx-auto">
          The edge fleet is currently quiet. Launch any of the 10 zero-day attack scenarios (like{" "}
          <span className="font-mono text-[#00d293]">ATK-03</span> or{" "}
          <span className="font-mono text-[#f5a623]">ATK-06</span>) in Scenario Studio to inspect a live attack chain.
        </p>
        <button
          type="button"
          onClick={onGoToScenarios}
          className="mt-5 inline-flex items-center gap-2 rounded-lg bg-[#00d293] px-4 py-2 text-sm font-semibold text-[#041410] hover:bg-[#00e4a0]"
        >
          <Sparkles className="h-4 w-4" /> Open Scenario Studio
        </button>
      </div>
    );
  }

  const sb = (detail?.score_breakdown || {}) as Record<string, number>;
  const scoreBars = [
    { label: "Plane Correlation", val: sb.plane_correlation_pts ?? 0, max: 30, color: "bg-sky-400" },
    { label: "Baseline Anomaly", val: sb.baseline_anomaly_pts ?? 0, max: 28, color: "bg-[#f5a623]" },
    { label: "Unticketed Exposure", val: sb.unticketed_exposure_pts ?? 0, max: 14, color: "bg-orange-400" },
    { label: "Ticket Violation Bonus", val: sb.ticket_violation_bonus ?? 0, max: 22, color: "bg-rose-500" },
    { label: "Tunnel / Route Novelty", val: sb.tunnel_route_pts ?? 0, max: 14, color: "bg-purple-400" },
    { label: "Egress / Config Risk", val: sb.egress_config_pts ?? 0, max: 12, color: "bg-amber-400" },
  ];

  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
      {/* Left: incident queue */}
      <div className="xl:col-span-3 space-y-2.5 max-h-[820px] overflow-auto pr-1">
        <p className="text-xs font-semibold uppercase tracking-wider text-[#8ca3ba] px-1">
          Correlated Incidents ({incidents.length})
        </p>
        {incidents.map((inc) => {
          const active = detail?.incident_id === inc.incident_id;
          return (
            <button
              key={inc.incident_id}
              type="button"
              onClick={() => onSelectIncident(inc.incident_id)}
              className={`w-full text-left rounded-xl border p-3.5 transition ${
                active
                  ? "border-[#00d293] bg-[#00d293]/10"
                  : "border-[#1e3148] bg-[#0b1624] hover:border-[#2e4a6c]"
              }`}
            >
              <div className="flex items-center justify-between gap-2 mb-1">
                <span className="font-mono text-[11px] font-bold text-[#00d293]">{inc.incident_id}</span>
                <span
                  className={`rounded px-1.5 py-0.5 text-[9.5px] font-semibold uppercase ${
                    inc.status === "open"
                      ? "bg-rose-500/20 text-rose-300"
                      : inc.status === "contained"
                      ? "bg-sky-500/20 text-sky-300"
                      : "bg-[#00d293]/20 text-[#00d293]"
                  }`}
                >
                  {inc.status}
                </span>
              </div>
              <p className="text-xs font-semibold text-white line-clamp-2">{inc.title}</p>
              <div className="mt-2 flex items-center justify-between text-[10px] text-[#8ca3ba]">
                <span className="font-mono">{inc.device_id}</span>
                <span className="font-mono font-bold text-white">{inc.confidence_score.toFixed(1)}%</span>
              </div>
              {inc.ticket_violation && (
                <div className="mt-1.5 inline-flex items-center gap-1 rounded bg-rose-500/20 border border-rose-500/40 px-1.5 py-0.5 text-[9.5px] font-bold text-rose-300">
                  <AlertOctagon className="h-3 w-3" /> TICKET_SCOPE_VIOLATION
                </div>
              )}
            </button>
          );
        })}
      </div>

      {/* Right: Hero Chain Explorer */}
      {detail && (
        <div className="xl:col-span-9 space-y-5">
          {/* Top Summary Header */}
          <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-5">
            <div className="flex flex-wrap items-start justify-between gap-4">
              <div>
                <div className="flex flex-wrap items-center gap-2 mb-1.5">
                  <span className="font-mono text-xs font-bold text-[#00d293]">{detail.incident_id}</span>
                  <span className="rounded-full border border-rose-500/40 bg-rose-500/15 px-2.5 py-0.5 text-[10px] font-bold uppercase text-rose-300">
                    {detail.severity}
                  </span>
                  {detail.ticket_violation && (
                    <span className="rounded-full border border-rose-500 bg-rose-500/25 px-2.5 py-0.5 text-[10px] font-bold text-rose-200">
                      TICKET_SCOPE_VIOLATION ({detail.ticket_id})
                    </span>
                  )}
                </div>
                <h2 className="text-lg font-bold text-white">{detail.title}</h2>
                <p className="mt-1 text-xs text-[#8ca3ba]">
                  Device: <span className="font-mono text-white">{detail.device_id}</span> · Actor:{" "}
                  <span className="font-mono text-white">{detail.actor_id}</span> · Stage:{" "}
                  <span className="text-[#f5a623] font-medium">{detail.attack_stage}</span>
                </p>
              </div>
              <div className="flex items-center gap-4">
                <div className="text-right">
                  <p className="text-[10px] uppercase tracking-wider text-[#8ca3ba]">Chain Confidence</p>
                  <p className="text-3xl font-bold font-mono text-[#00d293]">
                    {detail.confidence_score.toFixed(1)}
                    <span className="text-base text-[#6d85a1]">/100</span>
                  </p>
                  <p className="text-[10px] font-mono text-[#6d85a1]">
                    struct {detail.structural_score.toFixed(1)} · PyTorch {detail.neural_score.toFixed(1)}
                  </p>
                </div>
              </div>
            </div>

            {feedback && (
              <div
                className={`mt-4 flex items-center gap-2 rounded-lg border px-3.5 py-2.5 text-xs ${
                  feedback.kind === "ok"
                    ? "border-[#00d293]/50 bg-[#00d293]/10 text-[#00d293]"
                    : "border-rose-500/50 bg-rose-500/10 text-rose-300"
                }`}
              >
                {feedback.kind === "ok" ? (
                  <CheckCircle2 className="h-4 w-4 shrink-0" />
                ) : (
                  <ShieldAlert className="h-4 w-4 shrink-0" />
                )}
                <span>{feedback.text}</span>
              </div>
            )}
          </div>

          {/* React Flow Graph */}
          <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] overflow-hidden">
            <div className="flex items-center justify-between border-b border-[#1e3148] px-4 py-2.5">
              <div>
                <h3 className="text-xs font-bold uppercase tracking-wider text-white">
                  Interactive Temporal Attack Chain (NetworkX → React Flow)
                </h3>
                <p className="text-[11px] text-[#8ca3ba]">
                  Click any node to inspect normalized multi-plane evidence details
                </p>
              </div>
              <span className="font-mono text-[10px] text-[#00d293]">
                {detail.graph.node_count} nodes · {detail.graph.edge_count} edges
              </span>
            </div>
            <div className="h-[290px] w-full">
              <ReactFlow
                nodes={rfNodes}
                edges={rfEdges}
                nodeTypes={nodeTypes}
                fitView
                fitViewOptions={{ padding: 0.2 }}
                onNodeClick={(_e, node) => setSelectedNodeId(node.id)}
                proOptions={{ hideAttribution: true }}
              >
                <Background color="#1a2f47" gap={20} />
                <Controls />
              </ReactFlow>
            </div>
            {selectedEvidence && (
              <div className="border-t border-[#1e3148] bg-[#07111e] px-4 py-3 text-xs">
                <div className="flex flex-wrap items-center gap-3 mb-1">
                  <span className="font-mono font-bold text-[#00d293]">{selectedEvidence.event_id}</span>
                  <span className="font-mono text-[#8ca3ba]">{selectedEvidence.vendor}</span>
                  <span className="font-mono text-[#f5a623]">scope: {selectedEvidence.scope_tag}</span>
                  <span className="font-mono text-[#9fb3c8]">
                    {selectedEvidence.timestamp.replace("T", " ").slice(0, 19)}Z
                  </span>
                </div>
                <p className="text-[#e2ebf4]">{selectedEvidence.summary}</p>
              </div>
            )}
          </div>

          {/* Diff Viewer + Score Breakdown */}
          <div className="grid grid-cols-1 gap-5 lg:grid-cols-2">
            <DiffViewer diffText={detail.config_diff} title="Evidence Unified Config Diff" />

            <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4">
              <h3 className="text-xs font-bold uppercase tracking-wider text-white mb-3">
                Explainable Score Breakdown
              </h3>
              <div className="space-y-2.5">
                {scoreBars.map((item) => (
                  <div key={item.label}>
                    <div className="flex justify-between text-[11px] mb-1">
                      <span className="text-[#9fb3c8]">{item.label}</span>
                      <span className="font-mono text-white">{item.val.toFixed(1)} pts</span>
                    </div>
                    <div className="h-2 w-full rounded-full bg-[#152538] overflow-hidden">
                      <div
                        className={`h-full rounded-full ${item.color}`}
                        style={{ width: `${Math.min(100, Math.max(0, (item.val / item.max) * 100))}%` }}
                      />
                    </div>
                  </div>
                ))}
                <div className="pt-2 border-t border-[#1e3148] flex items-center justify-between text-xs">
                  <span className="text-[#8ca3ba]">PyTorch Neural Scorer (0.38 weight)</span>
                  <span className="font-mono font-bold text-[#00d293]">{detail.neural_score.toFixed(1)} / 100</span>
                </div>
              </div>
            </div>
          </div>

          {/* Safe-by-Design Reversible Response & One-Step Undo */}
          <div className="rounded-xl border border-[#00d293]/35 bg-[#0b1624] p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-4">
              <div>
                <h3 className="text-sm font-bold text-white flex items-center gap-2">
                  <ShieldCheck className="h-4 w-4 text-[#00d293]" />
                  Safe-by-Design Reversible Response
                </h3>
                <p className="text-xs text-[#8ca3ba] mt-0.5">
                  Full SHA-256 device snapshot is captured automatically before any action executes.
                </p>
              </div>
              <span className="rounded-full bg-[#00d293]/15 border border-[#00d293]/30 px-2.5 py-1 text-[10px] font-mono text-[#00d293]">
                Recommended: {detail.recommended_action}
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-3">
              <select
                value={chosenAction}
                onChange={(e) => setChosenAction(e.target.value)}
                disabled={!canRespond || busy}
                className="rounded-lg border border-[#1e3148] bg-[#07111e] px-3 py-2 text-xs font-mono text-white focus:border-[#00d293] focus:outline-none"
              >
                {ALLOW_LISTED_ACTIONS.map((a) => (
                  <option key={a} value={a}>
                    {a}
                  </option>
                ))}
              </select>

              <button
                type="button"
                disabled={!canRespond || busy}
                onClick={handleExecute}
                className="inline-flex items-center gap-2 rounded-lg bg-[#00d293] px-4 py-2 text-xs font-bold text-[#041410] transition hover:bg-[#00e4a0] disabled:opacity-45"
              >
                <Play className="h-3.5 w-3.5" />
                Execute Reversible Containment
              </button>

              {!canRespond && (
                <span className="text-[11px] text-amber-300">
                  Role <strong>{user.role}</strong> is read-only for response actions (ADMIN / RESPONDER required).
                </span>
              )}
            </div>

            {latestAction && (
              <div className="rounded-xl border border-[#1e3148] bg-[#07111e] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-3">
                  <div>
                    <p className="text-xs font-semibold text-white">
                      {latestAction.action_id} · {latestAction.action_type}
                    </p>
                    <p className="text-[11px] text-[#8ca3ba]">{latestAction.summary}</p>
                  </div>

                  {latestAction.status === "executed" ? (
                    <button
                      type="button"
                      disabled={!canRespond || busy}
                      onClick={() => handleUndo(latestAction.action_id)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-[#f5a623]/60 bg-[#f5a623]/15 px-3.5 py-2 text-xs font-bold text-[#f5a623] hover:bg-[#f5a623]/25 disabled:opacity-45"
                    >
                      <RotateCcw className="h-3.5 w-3.5" />
                      One-Step Undo / Restore
                    </button>
                  ) : (
                    <span className="inline-flex items-center gap-1.5 rounded-full border border-[#00d293]/50 bg-[#00d293]/15 px-3 py-1 text-xs font-bold text-[#00d293]">
                      <CheckCircle2 className="h-4 w-4" />
                      {latestAction.sha256_verified ? "SHA-256 State Verified" : "Hash Mismatch"}
                    </span>
                  )}
                </div>

                <div className="grid grid-cols-1 gap-2 md:grid-cols-3 text-[10.5px] font-mono">
                  <div className="rounded bg-[#0d1a2b] p-2 border border-[#16273c]">
                    <p className="text-[#6d85a1]">pre_action_sha256</p>
                    <p className="text-sky-300 truncate">{latestAction.pre_action_sha256}</p>
                  </div>
                  <div className="rounded bg-[#0d1a2b] p-2 border border-[#16273c]">
                    <p className="text-[#6d85a1]">post_action_sha256</p>
                    <p className="text-amber-300 truncate">{latestAction.post_action_sha256}</p>
                  </div>
                  <div className="rounded bg-[#0d1a2b] p-2 border border-[#16273c]">
                    <p className="text-[#6d85a1]">restored_sha256</p>
                    <p className={latestAction.sha256_verified ? "text-[#00d293] truncate" : "text-[#6d85a1] truncate"}>
                      {latestAction.restored_sha256 || "pending undo..."}
                    </p>
                  </div>
                </div>

                <DiffViewer
                  diffText={latestAction.status === "undone" ? latestAction.restore_diff : latestAction.action_diff}
                  title={
                    latestAction.status === "undone"
                      ? "Cryptographic Undo Verification Diff (Post-Action → Restored)"
                      : "Containment Diff (Pre-Action → Post-Action)"
                  }
                />
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
