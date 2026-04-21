"use client"

// Genel Bakış'taki global kernel event akışı: kaynağı ne olursa olsun
// (execmon, netmon, rules, tetragon) son event'ler tek listede akar. Her
// satırda renkli tip etiketi bulunduğundan ayrı bir filtre/lejant satırına
// gerek yok; alan listeye bırakılır. Satıra tıklamak süreç detayını açar.

import { useEffect, useState } from "react"
import { Activity } from "lucide-react"
import { cn } from "@/lib/utils"
import { getEvents, type EmbraEvent } from "@/lib/api"
import { eventColor, eventLine, fmtTime, metaFor } from "@/lib/events"

const LIMIT = 120

// Satır metninin rengi: severity öne çıksın, info nötr kalsın.
function messageColor(ev: EmbraEvent): string | undefined {
  const sev = (ev.severity ?? "").toLowerCase()
  if (sev === "critical") return "var(--danger)"
  if (sev === "high") return "var(--mango)"
  if (sev === "medium") return "var(--gold)"
  return undefined
}

export function EventsFeed({ onInspect }: { onInspect: (pid: number) => void }) {
  const [events, setEvents] = useState<EmbraEvent[] | null>(null)

  useEffect(() => {
    let alive = true
    const load = () =>
      getEvents({ limit: LIMIT })
        .then((e) => alive && setEvents(e))
        .catch(() => alive && setEvents([]))
    load()
    const t = setInterval(load, 5000)
    return () => {
      alive = false
      clearInterval(t)
    }
  }, [])

  return (
    <section className="flex h-full min-h-0 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-2 flex items-center gap-2">
        <span className="relative flex size-2.5">
          <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary opacity-50" />
          <span className="relative inline-flex size-2.5 rounded-full bg-primary" />
        </span>
        <Activity className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">Kernel Event Akışı</h2>
        {events && events.length > 0 && (
          <span className="ml-auto font-mono text-[11px] text-muted-foreground">
            son {events.length}
          </span>
        )}
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin">
        {events === null ? (
          <p className="py-4 text-center text-xs text-muted-foreground">Yükleniyor…</p>
        ) : events.length === 0 ? (
          <p className="py-4 text-center text-xs text-muted-foreground">
            Henüz event yok — sistem aktivitesi burada akar.
          </p>
        ) : (
          <ul className="space-y-0.5">
            {events.map((ev) => {
              const meta = metaFor(ev.type)
              const color = eventColor(ev, meta.color)
              const msgColor = messageColor(ev)
              const sev = (ev.severity ?? "").toLowerCase()
              return (
                <li key={ev.id}>
                  <button
                    type="button"
                    onClick={() => ev.pid && onInspect(ev.pid)}
                    disabled={!ev.pid}
                    className={cn(
                      "flex w-full items-start gap-2 rounded-md border-l-2 px-2 py-1 text-left text-[11px] leading-relaxed transition-colors enabled:hover:bg-muted/40 disabled:cursor-default",
                      sev === "critical" && "bg-destructive/10",
                    )}
                    style={{
                      borderLeftColor:
                        sev === "critical" || sev === "high" ? color : "transparent",
                    }}
                    title={ev.pid ? "Süreç detayını aç" : undefined}
                  >
                    <span className="shrink-0 pt-px font-mono text-[10px] text-muted-foreground">
                      {fmtTime(ev.time)}
                    </span>
                    <span
                      className="shrink-0 rounded px-1.5 py-0.5 text-[9px] font-semibold"
                      title={meta.desc}
                      style={{
                        backgroundColor: `color-mix(in oklab, ${color} 16%, transparent)`,
                        color,
                      }}
                    >
                      {meta.label}
                    </span>
                    {ev.comm && (
                      <span
                        className="shrink-0 font-mono"
                        style={{ color: "var(--blueberry-skin)" }}
                      >
                        {ev.comm}
                        <span className="text-muted-foreground">{ev.pid ? `[${ev.pid}]` : ""}</span>
                      </span>
                    )}
                    <span
                      className="min-w-0 break-all font-mono text-foreground/90"
                      style={msgColor ? { color: msgColor } : undefined}
                    >
                      {eventLine(ev)}
                    </span>
                  </button>
                </li>
              )
            })}
          </ul>
        )}
      </div>
    </section>
  )
}
