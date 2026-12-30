"use client";

import { useState } from "react";
import { CheckCircle2, Plug, ShieldAlert, ShieldCheck, RefreshCw } from "lucide-react";
import { apiFetch } from "@/lib/api";
import type { AuditEntry, AuditVerifyResult, ParserMeta } from "@/lib/types";

export function AuditAndRegistry({
  auditEntries,
  parsers,
  storageInfo,
  onAuditReload,
}: {
  auditEntries: AuditEntry[];
  parsers: ParserMeta[];
  storageInfo: { backend: string; status: string; mode?: string } | null;
  onAuditReload: () => Promise<void>;
}) {
  const [verifyRes, setVerifyRes] = useState<AuditVerifyResult | null>(null);
  const [verifying, setVerifying] = useState(false);

  async function runVerify() {
    setVerifying(true);
    try {
      const res = await apiFetch<AuditVerifyResult>("/api/v1/audit/verify");
      setVerifyRes(res);
      await onAuditReload();
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-6">
      {/* Audit Integrity Verification */}
      <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-bold text-white flex items-center gap-2">
              <ShieldCheck className="h-5 w-5 text-[#00d293]" />
              Tamper-Evident SHA-256 Hash-Chained Audit Ledger
            </h2>
            <p className="text-xs text-[#8ca3ba] mt-1">
              Every login, suppression, containment action, and one-step undo is cryptographically linked to the previous record.
            </p>
          </div>
          <button
            type="button"
            disabled={verifying}
            onClick={runVerify}
            className="inline-flex items-center gap-2 rounded-lg bg-[#00d293] px-4 py-2 text-xs font-bold text-[#041410] hover:bg-[#00e4a0] disabled:opacity-50"
          >
            <RefreshCw className={`h-3.5 w-3.5 ${verifying ? "animate-spin" : ""}`} />
            {verifying ? "Verifying Chain..." : "Verify SHA-256 Hash Chain"}
          </button>
        </div>

        {verifyRes && (
          <div
            className={`mt-4 rounded-xl border p-4 flex flex-wrap items-center justify-between gap-3 ${
              verifyRes.valid
                ? "border-[#00d293]/50 bg-[#00d293]/10"
                : "border-rose-500/60 bg-rose-500/15"
            }`}
          >
            <div className="flex items-center gap-3">
              {verifyRes.valid ? (
                <CheckCircle2 className="h-6 w-6 text-[#00d293]" />
              ) : (
                <ShieldAlert className="h-6 w-6 text-rose-400" />
              )}
              <div>
                <p className={`text-sm font-bold ${verifyRes.valid ? "text-[#00d293]" : "text-rose-300"}`}>
                  {verifyRes.valid ? "AUDIT CHAIN INTACT — ZERO TAMPERING DETECTED" : `TAMPER DETECTED AT ENTRY #${verifyRes.broken_at_id}`}
                </p>
                <p className="text-[11px] font-mono text-[#cbd5e1]">
                  {verifyRes.total_entries} verified records · head_hash: {verifyRes.head_hash.slice(0, 24)}...
                </p>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Audit Log Table */}
      <div className="rounded-xl border border-[#1e3148] bg-[#0b1624] overflow-hidden">
        <div className="border-b border-[#1e3148] px-4 py-3 text-xs font-bold uppercase tracking-wider text-white">
          Immutable Event Chain ({auditEntries.length} records)
        </div>
        <div className="max-h-80 overflow-auto">
          <table className="w-full text-left text-xs">
            <thead className="sticky top-0 bg-[#0d1a2b] text-[10px] uppercase text-[#6d85a1] border-b border-[#1e3148]">
              <tr>
                <th className="px-4 py-2.5">#</th>
                <th className="px-3 py-2.5">UTC Timestamp</th>
                <th className="px-3 py-2.5">Actor / Role</th>
                <th className="px-3 py-2.5">Action</th>
                <th className="px-3 py-2.5">Target</th>
                <th className="px-3 py-2.5">Outcome</th>
                <th className="px-4 py-2.5">SHA-256 Chain Link</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#152436]">
              {auditEntries.map((row) => (
                <tr key={row.id} className="hover:bg-[#101f32]">
                  <td className="px-4 py-2 font-mono text-[#6d85a1]">{row.id}</td>
                  <td className="px-3 py-2 font-mono text-[11px] text-[#8ca3ba] whitespace-nowrap">
                    {row.timestamp.replace("T", " ").slice(0, 19)}Z
                  </td>
                  <td className="px-3 py-2 whitespace-nowrap">
                    <span className="font-mono text-white">{row.actor}</span>
                    <span className="ml-1.5 text-[10px] font-mono text-[#00d293]">{row.role}</span>
                  </td>
                  <td className="px-3 py-2 font-mono text-[11px] text-sky-300 whitespace-nowrap">{row.action}</td>
                  <td className="px-3 py-2 font-mono text-[11px] text-[#cbd5e1]">{row.target}</td>
                  <td className="px-3 py-2 font-mono text-[11px] text-[#00d293]">{row.outcome}</td>
                  <td className="px-4 py-2 font-mono text-[10px] text-[#6d85a1] whitespace-nowrap">
                    {row.prev_hash.slice(0, 8)} → <span className="text-[#00d293]">{row.entry_hash.slice(0, 12)}</span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Vendor-Neutral Parser Plugin Registry */}
      <section>
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <h2 className="text-sm font-bold uppercase tracking-wider text-white flex items-center gap-2">
            <Plug className="h-4 w-4 text-[#00d293]" />
            Vendor-Neutral Parser Plugin Registry ({parsers.length} Active Parsers)
          </h2>
          {storageInfo && (
            <span className="rounded-full border border-sky-500/40 bg-sky-500/10 px-3 py-0.5 text-[11px] font-mono text-sky-300">
              Storage Adapter: {storageInfo.backend.toUpperCase()} ({storageInfo.status})
            </span>
          )}
        </div>
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {parsers.map((p) => (
            <div key={p.parser_name} className="rounded-xl border border-[#1e3148] bg-[#0b1624] p-4">
              <div className="flex items-center justify-between gap-2 mb-1.5">
                <span className="font-mono text-xs font-bold text-[#00d293]">{p.parser_name}</span>
                <span className="rounded bg-[#112031] border border-[#1e3148] px-2 py-0.5 text-[10px] font-mono text-[#cbd5e1]">
                  v{p.version} · {p.plane}
                </span>
              </div>
              <p className="text-xs font-semibold text-white">{p.vendor}</p>
              <p className="mt-1 text-[11px] text-[#8ca3ba]">{p.description}</p>
              <div className="mt-3 flex flex-wrap gap-1">
                {p.supported_source_types.map((st) => (
                  <span key={st} className="rounded bg-[#08121f] border border-[#16273c] px-1.5 py-0.5 text-[10px] font-mono text-sky-300">
                    {st}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}
