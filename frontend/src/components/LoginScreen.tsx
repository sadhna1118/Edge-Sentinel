"use client";

import { useState } from "react";
import { Lock, ShieldCheck, AlertCircle, UserCheck } from "lucide-react";
import { EdgeSentinelLogo } from "./EdgeSentinelLogo";
import { apiFetch } from "@/lib/api";
import type { UserPublic } from "@/lib/types";

const ROLE_PRESETS = [
  { username: "sadhna", role: "ADMIN", label: "Sadhna (Leader)" },
  { username: "responder", role: "RESPONDER", label: "SecOps Responder" },
  { username: "analyst", role: "ANALYST", label: "SOC Analyst" },
  { username: "auditor", role: "AUDITOR", label: "Auditor" },
];

export function LoginScreen({ onSuccess }: { onSuccess: (user: UserPublic) => void }) {
  const [username, setUsername] = useState("sadhna");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const data = await apiFetch<{ user: UserPublic }>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({ username: username.trim(), password }),
      });
      onSuccess(data.user);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Authentication failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen flex items-center justify-center p-6 bg-[#060e18] relative overflow-hidden">
      {/* Subtle decorative glow */}
      <div className="pointer-events-none absolute -top-40 left-1/4 h-96 w-96 rounded-full bg-[#00d293]/10 blur-[120px]" />
      <div className="pointer-events-none absolute -bottom-40 right-1/4 h-96 w-96 rounded-full bg-[#f5a623]/10 blur-[120px]" />

      <div className="w-full max-w-md rounded-2xl border border-[#1e3148] bg-[#0b1624]/95 p-8 shadow-2xl relative z-10">
        <div className="mb-6 flex justify-center">
          <EdgeSentinelLogo size="lg" />
        </div>
        <div className="mb-6 rounded-xl border border-[#1e3148] bg-[#08121f] p-3.5 text-center">
          <p className="text-xs font-medium text-[#cbd5e1]">
            One odd event is a weak signal.{" "}
            <span className="text-[#00d293] font-semibold">A chain of them is an attack.</span>
          </p>
        </div>

        <div className="mb-4">
          <p className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-[#8ca3ba]">
            Select Operator Role
          </p>
          <div className="grid grid-cols-2 gap-2">
            {ROLE_PRESETS.map((p) => {
              const active = username === p.username;
              return (
                <button
                  key={p.username}
                  type="button"
                  onClick={() => setUsername(p.username)}
                  className={`flex items-center justify-between rounded-lg border px-2.5 py-2 text-left text-xs transition ${
                    active
                      ? "border-[#00d293]/60 bg-[#00d293]/10 text-white"
                      : "border-[#1e3148] bg-[#08121f] text-[#8ca3ba] hover:border-[#2c4666]"
                  }`}
                >
                  <span className="truncate font-medium">{p.label}</span>
                  <span className="ml-1 rounded bg-[#14253a] px-1.5 py-0.5 text-[9px] font-mono text-[#00d293]">
                    {p.role}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <form onSubmit={handleSubmit} className="space-y-4">
          <div>
            <label htmlFor="es-username" className="block text-xs font-medium text-[#8ca3ba] mb-1.5">
              Username
            </label>
            <div className="relative">
              <UserCheck className="absolute left-3 top-2.5 h-4 w-4 text-[#5b7592]" />
              <input
                id="es-username"
                name="username"
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                autoComplete="username"
                className="w-full rounded-lg border border-[#1e3148] bg-[#07111e] pl-9 pr-3 py-2 text-sm text-white placeholder-[#4b627c] focus:border-[#00d293] focus:outline-none"
                placeholder="sadhna"
              />
            </div>
          </div>

          <div>
            <label htmlFor="es-password" className="block text-xs font-medium text-[#8ca3ba] mb-1.5">
              Password
            </label>
            <div className="relative">
              <Lock className="absolute left-3 top-2.5 h-4 w-4 text-[#5b7592]" />
              <input
                id="es-password"
                name="password"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                autoComplete="current-password"
                className="w-full rounded-lg border border-[#1e3148] bg-[#07111e] pl-9 pr-3 py-2 text-sm text-white placeholder-[#4b627c] focus:border-[#00d293] focus:outline-none"
                placeholder="Enter password from edgesentinel/.env"
              />
            </div>
          </div>

          {error && (
            <div className="flex items-center gap-2 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs text-rose-300">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full flex items-center justify-center gap-2 rounded-lg bg-[#00d293] px-4 py-2.5 text-sm font-semibold text-[#041410] transition hover:bg-[#00e4a0] disabled:opacity-50"
          >
            <ShieldCheck className="h-4 w-4" />
            {loading ? "Authenticating (Argon2id)..." : "Sign In to SOC Console"}
          </button>
        </form>

        <div className="mt-5 flex items-center justify-between border-t border-[#1e3148] pt-4 text-[11px] text-[#6d85a1]">
          <span>Argon2id · HttpOnly JWT · CSRF</span>
          <span className="font-mono text-[#8ca3ba]">sandbox: .env</span>
        </div>
      </div>
    </div>
  );
}
