"use client";

import { Activity, BarChart3, FlaskConical, GitBranch, LogOut, ShieldCheck, Wifi, WifiOff } from "lucide-react";
import { EdgeSentinelLogo } from "./EdgeSentinelLogo";
import type { UserPublic } from "@/lib/types";

export type TabId = "overview" | "explorer" | "scenarios" | "lofo" | "audit";

const TABS: Array<{ id: TabId; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { id: "overview", label: "Command Overview", icon: Activity },
  { id: "explorer", label: "Incident Chain Explorer", icon: GitBranch },
  { id: "scenarios", label: "Scenario Studio", icon: FlaskConical },
  { id: "lofo", label: "LOFO Benchmark Lab", icon: BarChart3 },
  { id: "audit", label: "Audit & Registry", icon: ShieldCheck },
];

export function HeaderBar({
  activeTab,
  onTabChange,
  user,
  wsConnected,
  openIncidentsCount,
  onLogout,
}: {
  activeTab: TabId;
  onTabChange: (tab: TabId) => void;
  user: UserPublic;
  wsConnected: boolean;
  openIncidentsCount: number;
  onLogout: () => void;
}) {
  return (
    <header className="sticky top-0 z-30 border-b border-[#1e3148] bg-[#060e18]/95 backdrop-blur">
      <div className="mx-auto max-w-[1440px] px-4 sm:px-6">
        <div className="flex h-16 items-center justify-between gap-4">
          <EdgeSentinelLogo size="md" />

          <div className="flex items-center gap-3">
            <div
              className={`hidden sm:flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[11px] font-medium ${
                wsConnected
                  ? "border-[#00d293]/40 bg-[#00d293]/10 text-[#00d293]"
                  : "border-amber-500/40 bg-amber-500/10 text-amber-300"
              }`}
            >
              {wsConnected ? <Wifi className="h-3.5 w-3.5" /> : <WifiOff className="h-3.5 w-3.5" />}
              <span>{wsConnected ? "Live Stream" : "Reconnecting"}</span>
            </div>

            <div className="flex items-center gap-2 rounded-lg border border-[#1e3148] bg-[#0b1624] px-3 py-1.5">
              <div className="text-right">
                <p className="text-xs font-semibold text-white leading-none">{user.username}</p>
                <p className="text-[10px] font-mono text-[#00d293] mt-0.5 leading-none">{user.role}</p>
              </div>
              <button
                type="button"
                onClick={onLogout}
                title="Logout"
                className="ml-1 rounded-md p-1.5 text-[#8ca3ba] transition hover:bg-[#17293f] hover:text-white"
              >
                <LogOut className="h-4 w-4" />
              </button>
            </div>
          </div>
        </div>

        <nav className="flex gap-1 overflow-x-auto pb-0" aria-label="Primary Navigation">
          {TABS.map((t) => {
            const Icon = t.icon;
            const active = activeTab === t.id;
            return (
              <button
                key={t.id}
                type="button"
                onClick={() => onTabChange(t.id)}
                className={`relative flex items-center gap-2 whitespace-nowrap px-4 py-2.5 text-xs font-semibold transition border-b-2 ${
                  active
                    ? "border-[#00d293] text-[#00d293] bg-[#00d293]/5"
                    : "border-transparent text-[#8ca3ba] hover:text-white hover:bg-[#0d1a2a]"
                }`}
              >
                <Icon className="h-4 w-4" />
                <span>{t.label}</span>
                {t.id === "explorer" && openIncidentsCount > 0 && (
                  <span className="ml-0.5 rounded-full bg-rose-500 px-1.5 py-0.2 text-[10px] font-bold text-white">
                    {openIncidentsCount}
                  </span>
                )}
              </button>
            );
          })}
        </nav>
      </div>
    </header>
  );
}
