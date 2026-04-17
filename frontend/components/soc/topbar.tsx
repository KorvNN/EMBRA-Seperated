"use client"

import { Search, KeyRound, TriangleAlert, Activity, RefreshCw, ShieldCheck } from "lucide-react"

// Topbar, lacivert sidebar ile birlikte beyaz içerik alanını saran koyu
// "çerçeve"nin parçası — renkleri tema token'ları yerine sidebar'ın koyu
// paletinden gelir (açık temada da lacivert kalır).
export function Topbar({
  title,
  backendOk,
  alertCount,
  processCount,
  lastUpdate,
  search,
  onSearch,
  token,
  onToken,
  onRefresh,
}: {
  title: string
  backendOk: boolean
  alertCount: number
  processCount: number
  lastUpdate: Date | null
  search: string
  onSearch: (v: string) => void
  token: string
  onToken: (v: string) => void
  onRefresh: () => void
}) {
  return (
    <header className="flex items-center gap-4 border-b border-[#2c437e] bg-[#1c2d5a] px-4 py-3 lg:px-6">
      <div className="min-w-0">
        <div className="flex items-center gap-2">
          <h1 className="truncate text-base font-semibold text-[#e1e8f5] lg:text-lg">{title}</h1>
          {!backendOk ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#ff6b6b]/40 bg-[#ff6b6b]/15 px-2 py-0.5 text-[11px] font-medium text-[#ff8a8a]">
              <TriangleAlert className="size-3" aria-hidden />
              Backend'e ulaşılamıyor
            </span>
          ) : alertCount > 0 ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#ff6b6b]/40 bg-[#ff6b6b]/15 px-2 py-0.5 text-[11px] font-medium text-[#ff8a8a]">
              <TriangleAlert className="size-3" aria-hidden />
              {alertCount} aktif anomali
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-[#7fa3dd]/40 bg-[#7fa3dd]/15 px-2 py-0.5 text-[11px] font-medium text-[#a9c2e8]">
              <ShieldCheck className="size-3" aria-hidden />
              Sistem izleniyor
            </span>
          )}
        </div>
        <p className="truncate text-xs text-[#8fa3cf]">
          eBPF kernel telemetrisi · son güncelleme{" "}
          <span className="font-mono text-[#c3cfe8]">
            {lastUpdate ? lastUpdate.toLocaleTimeString("tr-TR") : "—"}
          </span>
        </p>
      </div>

      <div className="ml-auto hidden items-center gap-2 rounded-lg border border-[#2c437e] bg-[#16244a] px-3 py-2 md:flex">
        <Search className="size-4 text-[#8fa3cf]" aria-hidden />
        <input
          type="search"
          value={search}
          onChange={(e) => onSearch(e.target.value)}
          placeholder="Süreç, kullanıcı, IP ara…"
          className="w-36 bg-transparent text-sm text-[#e1e8f5] placeholder:text-[#8fa3cf] focus:outline-none lg:w-48"
          aria-label="Telemetri ara"
        />
      </div>

      <div
        className="hidden items-center gap-2 rounded-lg border border-[#2c437e] bg-[#16244a] px-3 py-2 sm:flex"
        title="Aksiyon (kill/suspend) token'ı — sunucu açılışında SYSWARD_TOKEN olarak loglanır"
      >
        <KeyRound className="size-4 text-[#8fa3cf]" aria-hidden />
        <input
          type="password"
          value={token}
          onChange={(e) => onToken(e.target.value)}
          placeholder="Aksiyon token'ı"
          className="w-28 bg-transparent font-mono text-sm text-[#e1e8f5] placeholder:font-sans placeholder:text-[#8fa3cf] focus:outline-none lg:w-36"
          aria-label="Aksiyon token'ı"
          autoComplete="off"
        />
      </div>

      <div className="flex items-center gap-2">
        <span className="hidden items-center gap-1.5 rounded-lg border border-[#2c437e] bg-[#16244a] px-2.5 py-2 text-xs text-[#8fa3cf] sm:flex">
          <Activity className="size-4 text-[#ffae34]" aria-hidden />
          <span className="font-mono text-[#e1e8f5]">{processCount}</span> proc
        </span>
        <button
          type="button"
          onClick={onRefresh}
          className="grid size-9 place-items-center rounded-lg border border-[#2c437e] bg-[#16244a] text-[#8fa3cf] transition-colors hover:text-[#e1e8f5]"
          aria-label="Yenile"
          title="Yenile"
        >
          <RefreshCw className="size-4" aria-hidden />
        </button>
      </div>
    </header>
  )
}
