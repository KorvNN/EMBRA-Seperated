"use client"

import { useEffect, useRef, useState } from "react"
import { Radio, Pause, Play } from "lucide-react"
import { cn } from "@/lib/utils"
import {
  normalizeSeverity,
  threatSeverity,
  type Alert,
  type Connection,
  type Severity,
} from "@/lib/api"
import { alertMessage } from "@/lib/events"
import { useI18n } from "@/lib/i18n"

type StreamEvent = {
  id: number
  time: string
  kind: string
  text?: string
  alert?: Alert
  severity: Severity
}

// Bu panel koyu lacivert bir "terminal" — açık temadaki koyu severity
// renkleri burada okunmaz, bu yüzden parlak yerel varyantlar kullanılır.
const streamColor: Record<Severity, string> = {
  critical: "#ff6b6b",
  high: "#ffae34",
  medium: "#ffd700",
  low: "#7fa3dd",
}

function now() {
  const d = new Date()
  const pad = (n: number, l = 2) => String(n).padStart(l, "0")
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}.${pad(d.getMilliseconds(), 3)}`
}

// Alarm ve bağlantı verisinden gerçek bir olay akışı üretir: her yeni
// alarm/bağlantı ilk görüldüğü anda zaman damgasıyla akışa düşer.
export function TelemetryStream({
  alerts,
  connections,
}: {
  alerts: Alert[]
  connections: Connection[]
}) {
  const { t } = useI18n()
  const [events, setEvents] = useState<StreamEvent[]>([])
  const [paused, setPaused] = useState(false)
  const seen = useRef(new Set<string>())
  const idRef = useRef(1)

  useEffect(() => {
    if (paused) return
    const fresh: StreamEvent[] = []

    for (const a of alerts) {
      const key = `alert|${a.pid}|${a.source}|${a.reason}`
      if (seen.current.has(key)) continue
      seen.current.add(key)
      fresh.push({
        id: idRef.current++,
        time: now(),
        kind: (a.source || "alert").toUpperCase(),
        alert: a,
        severity: normalizeSeverity(a.severity),
      })
    }

    for (const c of connections) {
      const key = `conn|${c.pid}|${c.dst_ip}|${c.dst_port}`
      if (seen.current.has(key)) continue
      seen.current.add(key)
      fresh.push({
        id: idRef.current++,
        time: now(),
        kind: "NET",
        text: `${c.comm} (pid ${c.pid}) → ${c.dst_ip}:${c.dst_port}${
          c.threat_status !== "clean" ? ` · ${c.threat_status.toUpperCase()}` : ""
        }`,
        severity: threatSeverity(c.threat_status),
      })
    }

    if (fresh.length) setEvents((prev) => [...fresh.reverse(), ...prev].slice(0, 60))
  }, [alerts, connections, paused])

  return (
    <section className="flex h-full flex-col rounded-2xl border border-[#2c437e] bg-[#1c2d5a] p-4">
      <div className="mb-3 flex items-center gap-2">
        <span className="relative flex size-2.5">
          {!paused && (
            <span className="absolute inline-flex size-full animate-ping rounded-full bg-[#ffae34] opacity-60" />
          )}
          <span className="relative inline-flex size-2.5 rounded-full bg-[#ffae34]" />
        </span>
        <Radio className="size-4 text-[#ffae34]" aria-hidden />
        <h2 className="text-sm font-semibold text-[#e1e8f5]">Canlı Telemetri Akışı</h2>
        <button
          type="button"
          onClick={() => setPaused((p) => !p)}
          className="ml-auto inline-flex items-center gap-1.5 rounded-md border border-[#2c437e] bg-[#16244a] px-2.5 py-1 text-[11px] text-[#9fb0d4] transition-colors hover:text-[#e1e8f5]"
        >
          {paused ? <Play className="size-3" aria-hidden /> : <Pause className="size-3" aria-hidden />}
          {paused ? "Devam" : "Duraklat"}
        </button>
      </div>

      <div className="min-h-40 flex-1 overflow-y-auto scrollbar-thin rounded-lg bg-[#101a38] p-2 font-mono text-[12px] leading-relaxed">
        {events.length === 0 && (
          <p className="px-2 py-1 text-[#8fa3cf]">
            Olay bekleniyor — yeni alarm ve bağlantılar burada akar.
          </p>
        )}
        {events.map((e) => {
          const color = streamColor[e.severity]
          const isCritical = e.severity === "critical"
          return (
            <div
              key={e.id}
              className={cn(
                "animate-telemetry flex items-start gap-3 rounded px-2 py-1",
                isCritical && "bg-[#ff6b6b]/10",
              )}
            >
              <span className="shrink-0 text-[#8fa3cf]">{e.time}</span>
              <span
                className="shrink-0 rounded px-1.5 text-[10px] font-semibold uppercase leading-5"
                style={{
                  backgroundColor: `color-mix(in oklab, ${color} 18%, transparent)`,
                  color,
                }}
              >
                {e.kind.toUpperCase()}
              </span>
              <span className="break-all" style={{ color: isCritical ? "#ff8a8a" : "#c3cfe8" }}>
                {e.alert
                  ? `${e.alert.process} (pid ${e.alert.pid}, ${e.alert.user}) — ${alertMessage(e.alert, t)}`
                  : e.text}
              </span>
            </div>
          )
        })}
      </div>
    </section>
  )
}
