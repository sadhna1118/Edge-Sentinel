"use client";

export function DiffViewer({ diffText, title = "Unified Config Diff" }: { diffText: string; title?: string }) {
  const lines = (diffText || "").split("\n");
  const hasContent = diffText && diffText.trim().length > 0;

  return (
    <div className="rounded-xl border border-[#1e3148] bg-[#07101c] overflow-hidden">
      <div className="flex items-center justify-between border-b border-[#1e3148] bg-[#0d1a2b] px-3 py-2">
        <span className="text-[11px] font-semibold uppercase tracking-wider text-[#cbd5e1]">{title}</span>
        <span className="text-[10px] font-mono text-[#6d85a1]">
          {hasContent ? `${lines.length} lines` : "no diff"}
        </span>
      </div>
      {hasContent ? (
        <pre className="max-h-64 overflow-auto p-3 text-[11.5px] leading-5 font-mono">
          {lines.map((line, idx) => {
            let cls = "text-[#9fb3c8]";
            let bg = "";
            if (line.startsWith("+++") || line.startsWith("---")) {
              cls = "text-sky-300 font-semibold";
            } else if (line.startsWith("@@")) {
              cls = "text-amber-300";
              bg = "bg-amber-500/10";
            } else if (line.startsWith("+")) {
              cls = "text-emerald-300";
              bg = "bg-emerald-500/10";
            } else if (line.startsWith("-")) {
              cls = "text-rose-300";
              bg = "bg-rose-500/10";
            }
            return (
              <div key={idx} className={`px-1.5 rounded-sm whitespace-pre-wrap break-all ${bg} ${cls}`}>
                {line || " "}
              </div>
            );
          })}
        </pre>
      ) : (
        <div className="p-4 text-xs text-[#6d85a1]">No configuration diff lines attached to this incident.</div>
      )}
    </div>
  );
}
