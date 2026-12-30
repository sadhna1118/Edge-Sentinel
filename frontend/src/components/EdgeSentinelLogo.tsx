"use client";

export function EdgeSentinelLogo({ size = "md" }: { size?: "sm" | "md" | "lg" }) {
  const dim = size === "sm" ? "h-7 w-7" : size === "lg" ? "h-11 w-11" : "h-9 w-9";
  return (
    <div className="flex items-center gap-3 select-none">
      <div className={`${dim} relative flex items-center justify-center rounded-xl bg-[#00d293]/15 border border-[#00d293]/40`}>
        <svg viewBox="0 0 36 36" className="h-3/4 w-3/4" fill="none" aria-hidden="true">
          <line x1="6" y1="18" x2="30" y2="18" stroke="#00d293" strokeWidth="2.5" strokeLinecap="round" />
          <circle cx="7" cy="18" r="3" fill="#060e18" stroke="#00d293" strokeWidth="2" />
          <circle cx="15" cy="18" r="3" fill="#060e18" stroke="#00d293" strokeWidth="2" />
          <circle cx="23" cy="18" r="4.2" fill="#f5a623" />
          <circle cx="30" cy="18" r="2.6" fill="#060e18" stroke="#00d293" strokeWidth="2" />
        </svg>
      </div>
      <div>
        <div className="flex items-center gap-2">
          <span className={`font-bold tracking-tight text-white ${size === "lg" ? "text-2xl" : "text-lg"}`}>
            Edge<span className="text-[#00d293]">Sentinel</span>
          </span>
          <span className="hidden sm:inline-block rounded-full border border-[#00d293]/30 bg-[#00d293]/10 px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wider text-[#00d293]">
            Edge SOC
          </span>
        </div>
        {size !== "sm" && (
          <p className="text-[11px] text-[#8ca3ba] tracking-wide">
            Behaviour-Based Edge Detection
          </p>
        )}
      </div>
    </div>
  );
}
