"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { HeaderBar, type TabId } from "@/components/HeaderBar";
import { LoginScreen } from "@/components/LoginScreen";
import { CommandOverview } from "@/components/CommandOverview";
import { IncidentChainExplorer } from "@/components/IncidentChainExplorer";
import { ScenarioStudio } from "@/components/ScenarioStudio";
import { LofoBenchmarkLab } from "@/components/LofoBenchmarkLab";
import { AuditAndRegistry } from "@/components/AuditAndRegistry";
import { apiFetch } from "@/lib/api";
import type {
  AuditEntry,
  DatasetMeta,
  DeviceInfo,
  IncidentItem,
  LofoResults,
  ParserMeta,
  ScenarioMeta,
  ScenarioRunSummary,
  TelemetryEventItem,
  UserPublic,
} from "@/lib/types";

export default function HomePage() {
  const [user, setUser] = useState<UserPublic | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [activeTab, setActiveTab] = useState<TabId>("overview");
  const [wsConnected, setWsConnected] = useState(false);

  const [fleet, setFleet] = useState<DeviceInfo[]>([]);
  const [events, setEvents] = useState<TelemetryEventItem[]>([]);
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(null);
  const [scenarios, setScenarios] = useState<ScenarioMeta[]>([]);
  const [recentRuns, setRecentRuns] = useState<ScenarioRunSummary[]>([]);
  const [datasets, setDatasets] = useState<DatasetMeta[]>([]);
  const [lofo, setLofo] = useState<LofoResults | null>(null);
  const [auditEntries, setAuditEntries] = useState<AuditEntry[]>([]);
  const [parsers, setParsers] = useState<ParserMeta[]>([]);
  const [storageInfo, setStorageInfo] = useState<{ backend: string; status: string; mode?: string } | null>(null);

  const wsRef = useRef<WebSocket | null>(null);

  const loadAll = useCallback(async () => {
    const [fleetRes, telRes, incRes, scenRes, dsRes, audRes, regRes] = await Promise.all([
      apiFetch<{ devices: DeviceInfo[] }>("/api/v1/fleet"),
      apiFetch<{ events: TelemetryEventItem[] }>("/api/v1/telemetry?limit=80"),
      apiFetch<{ incidents: IncidentItem[] }>("/api/v1/incidents?limit=50"),
      apiFetch<{ scenarios: ScenarioMeta[]; recent_runs: ScenarioRunSummary[] }>("/api/v1/scenarios"),
      apiFetch<{ datasets: DatasetMeta[] }>("/api/v1/datasets"),
      apiFetch<{ entries: AuditEntry[] }>("/api/v1/audit?limit=100"),
      apiFetch<{ parsers: ParserMeta[]; storage_adapter: { backend: string; status: string; mode?: string } }>("/api/v1/registry/parsers"),
    ]);
    setFleet(fleetRes.devices);
    setEvents(telRes.events);
    setIncidents(incRes.incidents);
    setScenarios(scenRes.scenarios);
    setRecentRuns(scenRes.recent_runs);
    setDatasets(dsRes.datasets);
    setAuditEntries(audRes.entries);
    setParsers(regRes.parsers);
    setStorageInfo(regRes.storage_adapter);

    try {
      const lofoRes = await apiFetch<LofoResults>("/api/v1/lofo/latest");
      setLofo(lofoRes);
    } catch {
      // No LOFO run yet
    }
  }, []);

  // Initial session probe
  useEffect(() => {
    apiFetch<UserPublic>("/api/v1/auth/me")
      .then((u) => {
        setUser(u);
        apiFetch("/api/v1/auth/csrf").catch(() => {});
      })
      .catch(() => setUser(null))
      .finally(() => setAuthChecked(true));
  }, []);

  // Fetch data + open live WebSocket stream when signed in
  useEffect(() => {
    if (!user) return;
    loadAll().catch(() => {});

    let closedByUser = false;
    let retryTimer: ReturnType<typeof setTimeout> | null = null;
    let pingTimer: ReturnType<typeof setInterval> | null = null;

    function resolveWsUrl(): string | null {
      const configured = (process.env.NEXT_PUBLIC_WS_URL || "").trim().replace(/\/+$/, "");
      if (configured) return configured;
      if (typeof window !== "undefined") {
        const host = window.location.hostname;
        if (host === "127.0.0.1" || host === "localhost") {
          return "ws://127.0.0.1:8000/ws/telemetry";
        }
      }
      return null;
    }

    async function connectWs() {
      const wsBase = resolveWsUrl();
      if (!wsBase) {
        setWsConnected(false);
        return;
      }
      try {
        const { ws_token } = await apiFetch<{ ws_token: string }>("/api/v1/auth/ws-token");
        if (closedByUser) return;
        const ws = new WebSocket(`${wsBase}?token=${encodeURIComponent(ws_token)}`);
        wsRef.current = ws;

        ws.onopen = () => {
          setWsConnected(true);
          if (pingTimer) clearInterval(pingTimer);
          // Keep Render/cloud proxy WebSocket connections alive past idle timeouts
          pingTimer = setInterval(() => {
            if (ws.readyState === WebSocket.OPEN) {
              ws.send("ping");
            }
          }, 25000);
        };
        ws.onmessage = (evt) => {
          try {
            const msg = JSON.parse(evt.data);
            if (msg.type === "telemetry" && msg.data) {
              setEvents((prev) => {
                const exists = prev.some((e) => e.event_id === msg.data.event_id);
                return exists ? prev : [msg.data as TelemetryEventItem, ...prev].slice(0, 120);
              });
            } else if (msg.type === "incident" || msg.type === "containment" || msg.type === "undo_verified") {
              loadAll().catch(() => {});
            }
          } catch {
            // ignore malformed frame
          }
        };
        ws.onclose = () => {
          setWsConnected(false);
          if (pingTimer) {
            clearInterval(pingTimer);
            pingTimer = null;
          }
          if (!closedByUser) {
            retryTimer = setTimeout(connectWs, 4000);
          }
        };
      } catch {
        setWsConnected(false);
        if (!closedByUser) {
          retryTimer = setTimeout(connectWs, 5000);
        }
      }
    }

    connectWs();
    return () => {
      closedByUser = true;
      if (retryTimer) clearTimeout(retryTimer);
      if (pingTimer) clearInterval(pingTimer);
      if (wsRef.current) {
        wsRef.current.close();
        wsRef.current = null;
      }
    };
  }, [user, loadAll]);

  async function handleLogout() {
    try {
      await apiFetch("/api/v1/auth/logout", { method: "POST" });
    } catch {
      // clear UI session regardless
    }
    if (wsRef.current) wsRef.current.close();
    setUser(null);
    setWsConnected(false);
  }

  function handleInspectIncident(incidentId: string) {
    setSelectedIncidentId(incidentId);
    setActiveTab("explorer");
  }

  function handleDeviceClick(deviceId: string) {
    const match = incidents.find((i) => i.device_id === deviceId && i.status === "open") || incidents.find((i) => i.device_id === deviceId);
    if (match) {
      setSelectedIncidentId(match.incident_id);
      setActiveTab("explorer");
    }
  }

  if (!authChecked) {
    return (
      <div className="min-h-screen flex items-center justify-center bg-[#060e18] text-sm text-[#8ca3ba]">
        Initializing EdgeSentinel SOC Console...
      </div>
    );
  }

  if (!user) {
    return <LoginScreen onSuccess={(u) => setUser(u)} />;
  }

  const openIncidentsCount = incidents.filter((i) => i.status === "open").length;

  return (
    <div className="min-h-screen bg-[#060e18] text-[#e8f1f8]">
      <HeaderBar
        activeTab={activeTab}
        onTabChange={setActiveTab}
        user={user}
        wsConnected={wsConnected}
        openIncidentsCount={openIncidentsCount}
        onLogout={handleLogout}
      />

      <main className="mx-auto max-w-[1440px] px-4 sm:px-6 py-6">
        {activeTab === "overview" && (
          <CommandOverview
            fleet={fleet}
            events={events}
            incidents={incidents}
            onSelectDeviceIncident={handleDeviceClick}
          />
        )}

        {activeTab === "explorer" && (
          <IncidentChainExplorer
            incidents={incidents}
            selectedIncidentId={selectedIncidentId}
            onSelectIncident={setSelectedIncidentId}
            user={user}
            onRefresh={loadAll}
            onGoToScenarios={() => setActiveTab("scenarios")}
          />
        )}

        {activeTab === "scenarios" && (
          <ScenarioStudio
            scenarios={scenarios}
            datasets={datasets}
            recentRuns={recentRuns}
            user={user}
            onAfterRun={loadAll}
            onInspectIncident={handleInspectIncident}
          />
        )}

        {activeTab === "lofo" && (
          <LofoBenchmarkLab
            lofo={lofo}
            user={user}
            onUpdated={(res) => {
              setLofo(res);
              loadAll().catch(() => {});
            }}
          />
        )}

        {activeTab === "audit" && (
          <AuditAndRegistry
            auditEntries={auditEntries}
            parsers={parsers}
            storageInfo={storageInfo}
            onAuditReload={loadAll}
          />
        )}
      </main>
    </div>
  );
}
