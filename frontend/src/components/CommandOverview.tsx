"use client";

import { AlertTriangle, CheckCircle2, Radio, Router, Shield, Server, Ticket } from "lucide-react";
import type { DeviceInfo, IncidentItem, TelemetryEventItem } from "@/lib/types";

const PLANE_BADGE: Record<string, string> = {
  auth: "bg-sky-500/15 text-sky-300 border-sky-500/30",
  config: "bg-amber-500/15 text-amber-300 border-amber-500/30",
  tunnel: "bg-purple-500/15 text-purple-300 border-purple-500/30",
  routing: "bg-orange-500/15 text-orange-300 border-orange-500/30",
  flow: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
  ticket: "bg-slate-500/15 text-slate-300 border-slate-500/30",
};

function DeviceIcon({ role }: { role: string }) {
  if (role === "perimeter-firewall") return <Shield className="h-4 w-4 text-amber-300" />;
  if (role === "vpn-gateway") return <Radio className="h-4 w-4 text-purple-300" />;
  return <Router className="h-4 w-4 text-[#00d293]" />;
}

export function CommandOverview({
  fleet,
  events,
  incidents,
  onSelectDeviceIncident,
}: {
  fleet: DeviceInfo[];
  events: TelemetryEventItem[];
  incidents: IncidentItem[];
  onSelectDeviceIncident: (deviceId: string) => void;
}) {
  const openIncidents = incidents.filter((i) => i.status === "open");
  const suppressedCount = events.filter((e) => e.ticket_status === "suppressed").length;
  const coldStartDevices = fleet.filter((d) => d.is_cold_start);
  const violationsCount = events.filter((e) => e.ticket_status === "scope_violation").length;

  return (
    <div className="space-y-6">
      {/* KPI strip */}
      <div className="grid grid-cols-1 gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4">
          <div className="flex items-center justify-between text-xs text-[#8ca3ba]">
            <span>Open Correlated Incidents</span>
            <AlertTriangle className="h-4 w-4 text-rose-400" />
          </div>
          <p className="mt-2 text-3xl font-bold text-white">{openIncidents.length}</p>
          <p className="mt-1 text-[11px] text-[#6d85a1]">
            {incidents.length} total tracked chains ({violationsCount} ticket violations)
          </p>
        </div>

        <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4">
          <div className="flex items-center justify-between text-xs text-[#8ca3ba]">
            <span>Ticket-Suppressed Noise</span>
            <Ticket className="h-4 w-4 text-[#00d293]" />
          </div>
          <p className="mt-2 text-3xl font-bold text-[#00d293]">{suppressedCount}</p>
          <p className="mt-1 text-[11px] text-[#6d85a1]">
            Approved maintenance work suppressed cleanly
          </p>
        </div>

        <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4">
          <div className="flex items-center justify-between text-xs text-[#8ca3ba]">
            <span>Emulated Edge Fleet</span>
            <Server className="h-4 w-4 text-sky-400" />
          </div>
          <p className="mt-2 text-3xl font-bold text-white">{fleet.length}</p>
          <p className="mt-1 text-[11px] text-[#6d85a1]">
            Agentless · Routers, Firewalls & VPN Gateways
          </p>
        </div>

        <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4">
          <div className="flex items-center justify-between text-xs text-[#8ca3ba]">
            <span>Cold-Start Devices</span>
            <CheckCircle2 className="h-4 w-4 text-[#f5a623]" />
          </div>
          <p className="mt-2 text-3xl font-bold text-[#f5a623]">{coldStartDevices.length}</p>
          <p className="mt-1 text-[11px] text-[#6d85a1]">
            {coldStartDevices.length > 0
              ? `${coldStartDevices[0].device_id}: ${coldStartDevices[0].cold_start_maturity_pct}% mature (k=50)`
              : "All devices converged"}
          </p>
        </div>
      </div>

      {/* Fleet health cards with Cold-Start Maturity Gauges */}
      <div>
        <div className="mb-3 flex items-center justify-between">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-[#cbd5e1]">
            Sandboxed Edge Fleet & Cold-Start Maturity
          </h2>
          <span className="text-[11px] font-mono text-[#6d85a1]">
            alpha = n / (n + 50) · B_eff = alpha·B_dev + (1-alpha)·B_role
          </span>
        </div>

        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {fleet.map((d) => {
            const statusColor =
              d.status === "alert"
                ? "border-rose-500/50 bg-rose-500/5"
                : d.status === "contained"
                ? "border-sky-500/40 bg-sky-500/5"
                : d.is_cold_start
                ? "border-[#f5a623]/40 bg-[#0b1624]"
                : "border-[#1e3148] bg-[#0b1624]";
            const badgeColor =
              d.status === "alert"
                ? "bg-rose-500/20 text-rose-300 border-rose-500/40"
                : d.status === "contained"
                ? "bg-sky-500/20 text-sky-300 border-sky-500/40"
                : "bg-[#00d293]/15 text-[#00d293] border-[#00d293]/35";

            return (
              <div
                key={d.device_id}
                onClick={() => onSelectDeviceIncident(d.device_id)}
                className={`cursor-pointer rounded-xl border p-4 transition hover:border-[#00d293]/50 ${statusColor}`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-center gap-2.5">
                    <div className="flex h-9 w-9 items-center justify-center rounded-lg bg-[#112031] border border-[#1e3148]">
                      <DeviceIcon role={d.role} />
                    </div>
                    <div>
                      <p className="text-sm font-bold text-white font-mono">{d.device_id}</p>
                      <p className="text-[11px] text-[#8ca3ba]">{d.vendor}</p>
                    </div>
                  </div>
                  <span className={`rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase ${badgeColor}`}>
                    {d.status}
                  </span>
                </div>

                <div className="mt-3 grid grid-cols-3 gap-2 text-[11px]">
                  <div className="rounded-lg bg-[#08121f] px-2.5 py-1.5 border border-[#16273c]">
                    <p className="text-[#6d85a1]">Mgmt IP</p>
                    <p className="font-mono text-[#cbd5e1]">{d.mgmt_ip}</p>
                  </div>
                  <div className="rounded-lg bg-[#08121f] px-2.5 py-1.5 border border-[#16273c]">
                    <p className="text-[#6d85a1]">Tunnels/Routes</p>
                    <p className="font-mono text-[#cbd5e1]">
                      {d.active_tunnels} / {d.active_routes}
                    </p>
                  </div>
                  <div className="rounded-lg bg-[#08121f] px-2.5 py-1.5 border border-[#16273c]">
                    <p className="text-[#6d85a1]">Incidents</p>
                    <p className={`font-mono font-bold ${d.open_incidents > 0 ? "text-rose-400" : "text-[#00d293]"}`}>
                      {d.open_incidents}
                    </p>
                  </div>
                </div>

                {/* Cold-Start Maturity Gauge */}
                <div className="mt-3.5">
                  <div className="flex items-center justify-between text-[11px] mb-1">
                    <span className={d.is_cold_start ? "text-[#f5a623] font-semibold" : "text-[#8ca3ba]"}>
                      {d.is_cold_start ? "Cold-Start Learning" : "Baseline Maturity"} (n={d.observation_count})
                    </span>
                    <span className="font-mono font-semibold text-white">
                      {d.cold_start_maturity_pct.toFixed(1)}%
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-[#152538]">
                    <div
                      className={`h-full rounded-full transition-all ${
                        d.is_cold_start ? "bg-[#f5a623]" : "bg-[#00d293]"
                      }`}
                      style={{ width: `${Math.max(4, Math.min(100, d.cold_start_maturity_pct))}%` }}
                    />
                  </div>
                  <div className="mt-1 flex justify-between text-[10px] text-[#6d85a1]">
                    <span>Device weight: {(d.cold_start_alpha * 100).toFixed(1)}%</span>
                    <span>Role ({d.role}) weight: {d.role_weight_pct.toFixed(1)}%</span>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </div>

      {/* Live WebSocket Unified Telemetry Stream */}
      <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] overflow-hidden">
        <div className="flex items-center justify-between border-b border-[#1e3148] px-4 py-3">
          <div>
            <h2 className="text-sm font-semibold text-white">Unified Telemetry Stream (One Clock, One Identity)</h2>
            <p className="text-[11px] text-[#8ca3ba]">Real-time normalized ISO-8601 UTC events from all 6 vendor parsers</p>
          </div>
          <span className="rounded-full bg-[#112031] border border-[#1e3148] px-2.5 py-1 text-[11px] font-mono text-[#00d293]">
            {events.length} events
          </span>
        </div>

        <div className="max-h-96 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-[#0d1a2b] text-[10px] uppercase tracking-wider text-[#6d85a1] border-b border-[#1e3148]">
              <tr>
                <th className="px-4 py-2.5">UTC Timestamp</th>
                <th className="px-3 py-2.5">Plane</th>
                <th className="px-3 py-2.5">Device</th>
                <th className="px-3 py-2.5">Actor</th>
                <th className="px-3 py-2.5">Summary</th>
                <th className="px-3 py-2.5">Ticket</th>
                <th className="px-4 py-2.5 text-right">Score</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#152436]">
              {events.map((ev) => {
                const scorePct = Math.round(ev.anomaly_score * 100);
                const planeCls = PLANE_BADGE[ev.plane] || PLANE_BADGE.ticket;
                return (
                  <tr key={ev.event_id} className="hover:bg-[#101f32] transition">
                    <td className="px-4 py-2 font-mono text-[11px] text-[#8ca3ba] whitespace-nowrap">
                      {ev.timestamp.replace("T", " ").slice(0, 19)}Z
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap">
                      <span className={`rounded border px-1.5 py-0.5 text-[10px] font-mono uppercase ${planeCls}`}>
                        {ev.plane}
                      </span>
                    </td>
                    <td className="px-3 py-2 font-mono text-[11px] text-white whitespace-nowrap">{ev.device_id}</td>
                    <td className="px-3 py-2 font-mono text-[11px] text-[#9fb3c8] whitespace-nowrap">{ev.actor_id}</td>
                    <td className="px-3 py-2 text-[#cbd5e1] max-w-md truncate" title={ev.summary}>
                      {ev.summary}
                    </td>
                    <td className="px-3 py-2 whitespace-nowrap">
                      {ev.ticket_status === "scope_violation" ? (
                        <span className="rounded bg-rose-500/20 border border-rose-500/40 px-1.5 py-0.5 text-[10px] font-semibold text-rose-300">
                          SCOPE VIOLATION
                        </span>
                      ) : ev.ticket_status === "suppressed" ? (
                        <span className="rounded bg-[#00d293]/15 border border-[#00d293]/35 px-1.5 py-0.5 text-[10px] font-semibold text-[#00d293]">
                          SUPPRESSED
                        </span>
                      ) : (
                        <span className="text-[10px] text-[#556b84]">none</span>
                      )}
                    </td>
                    <td className="px-4 py-2 text-right font-mono font-semibold whitespace-nowrap">
                      <span
                        className={
                          scorePct >= 70
                            ? "text-rose-400"
                            : scorePct >= 40
                            ? "text-[#f5a623]"
                            : "text-[#00d293]"
                        }
                      >
                        {scorePct}
                      </span>
                    </td>
                  </tr>
                );
              })}
              {events.length === 0 && (
                <tr>
                  <td colSpan={7} className="px-4 py-8 text-center text-[#6d85a1]">
                    Waiting for telemetry stream events...
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
}
