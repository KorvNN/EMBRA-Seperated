"use client"

import { useEffect, useRef, useState } from "react"
import { Waves, ArrowUpRight } from "lucide-react"
import { severityColor, threatSeverity, type Connection } from "@/lib/api"

const BARS = 40

const statusLabel = { clean: "temiz", suspicious: "şüpheli", malicious: "zararlı" } as const

// Her poll turunda toplam connect sayısındaki artışı bir bar olarak çizer;
// tüm barlar gerçek /api/connections verisinden türetilir.
export function NetworkFlow({ connections }: { connections: Connection[] }) {
  const [bars, setBars] = useState<number[]>(() => Array(BARS).fill(0))
  const prevTotal = useRef<number | null>(null)

  useEffect(() => {
    const total = connections.reduce((s, c) => s + c.count, 0)
    if (prevTotal.current !== null) {
      const delta = Math.max(0, total - prevTotal.current)
      setBars((prev) => [...prev.slice(1), delta])
    }
    prevTotal.current = total
  }, [connections])

  const max = Math.max(1, ...bars)
  const top = [...connections].sort((a, b) => b.count - a.count).slice(0, 4)

  return (
    <section className="flex flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-3 flex items-center gap-2">
        <Waves className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">Network Flow</h2>
        <span className="ml-auto font-mono text-[11px] text-muted-foreground">
          connect() olayları · canlı
        </span>
      </div>

      <div
        className="flex h-24 items-end gap-[3px]"
        role="img"
        aria-label="Poll başına yeni bağlantı sayısı"
      >
        {bars.map((v, i) => {
          const h = v === 0 ? 4 : Math.max(10, (v / max) * 100)
          // Yoğun tur = daha parlak mavi. Trafik hacmi nötr bir sinyaldir,
          // tehdit değil; bu yüzden hiçbir bar uyarı rengi (turuncu/kırmızı)
          // taşımaz — kötü bağlantılar aşağıdaki listede işaretlenir.
          const busy = v > 0 && v / max > 0.6
          return (
            <div
              key={i}
              className="flex-1 rounded-sm transition-[height] duration-500"
              style={{
                height: `${h}%`,
                backgroundColor: busy ? "var(--chart-5)" : "var(--blueberry-skin)",
                boxShadow: busy ? "0 0 8px color-mix(in oklab, var(--chart-5) 40%, transparent)" : "none",
                opacity: v === 0 ? 0.35 : 1,
              }}
            />
          )
        })}
      </div>

      <ul className="mt-4 space-y-2">
        {top.length === 0 && (
          <li className="text-xs text-muted-foreground">Henüz bağlantı yakalanmadı.</li>
        )}
        {top.map((c) => {
          const color = severityColor[threatSeverity(c.threat_status)]
          return (
            <li key={`${c.pid}-${c.dst_ip}-${c.dst_port}`} className="flex items-center gap-3 text-xs">
              <ArrowUpRight className="size-4 shrink-0" style={{ color }} aria-hidden />
              <span className="truncate font-mono text-foreground">
                {c.dst_ip}:{c.dst_port}
              </span>
              <span className="truncate text-muted-foreground">
                {c.comm} · {statusLabel[c.threat_status] ?? c.threat_status}
              </span>
              <span className="ml-auto font-mono font-medium" style={{ color }}>
                {c.count}×
              </span>
            </li>
          )
        })}
      </ul>
    </section>
  )
}
