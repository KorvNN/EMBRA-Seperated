"use client"

// Genel Bakış'taki global kernel event akışı: kaynağı ne olursa olsun
// (execmon, netmon, rules, tetragon) son event'ler tek listede akar. Her
// satırda renkli tip etiketi bulunduğundan ayrı bir filtre/lejant satırına
// gerek yok; alan listeye bırakılır. Satıra tıklamak süreç detayını açar.

import { useEffect, useState } from "react"
import { Activity, Pause, Play } from "lucide-react"
import { cn } from "@/lib/utils"
import { getEvents, type EmbraEvent } from "@/lib/api"
import { eventColor, eventMessage, fmtTime, metaFor } from "@/lib/events"
import { useI18n, type TKey } from "@/lib/i18n"
import { NoveltyBadge } from "@/components/panels/novelty-badge"

// Satır metninin rengi: severity öne çıksın, info nötr kalsın.
function messageColor(ev: EmbraEvent): string | undefined {
  const sev = (ev.severity ?? "").toLowerCase()
  if (sev === "critical") return "var(--sev-critical)"
  if (sev === "high") return "var(--sev-high)"
  if (sev === "medium") return "var(--sev-medium)"
  return undefined
}

// Feed filtresi: tümü / önemli (medium+ ya da alarm) / yalnız alarm.
type FeedFilter = "all" | "important" | "alerts"

const filterKeys: Record<FeedFilter, TKey> = {
  all: "feed.all",
  important: "feed.important",
  alerts: "feed.alerts",
}

function isImportant(ev: EmbraEvent): boolean {
  if (ev.type === "alert") return true
  const sev = (ev.severity ?? "").toLowerCase()
  return sev === "medium" || sev === "high" || sev === "critical"
}

export function EventsFeed({ onInspect }: { onInspect: (pid: number) => void }) {
  const { t, prefs } = useI18n()
  const [events, setEvents] = useState<EmbraEvent[] | null>(null)
  const [paused, setPaused] = useState(false)
  const [filter, setFilter] = useState<FeedFilter>("all")
  // Satır limiti + yenileme aralığı Ayarlar'dan gelir.
  const limit = prefs.feedLimit

  useEffect(() => {
    if (paused) return // duraklatıldı: son liste ekranda donuk kalır
    let alive = true
    const load = () => {
      // "Alarm" backend'de filtrelenir (eski alarmlar da gelir); "Önemli"
      // geniş çekip client'ta elenir ki gürültü limiti doldurmasın.
      const params =
        filter === "alerts"
          ? { type: "alert", limit }
          : { limit: filter === "important" ? Math.max(500, limit) : limit }
      getEvents(params)
        .then((e) => {
          if (!alive) return
          setEvents(filter === "important" ? e.filter(isImportant).slice(0, limit) : e)
        })
        .catch(() => alive && setEvents([]))
    }
    load()
    const t = setInterval(load, prefs.pollMs)
    return () => {
      alive = false
      clearInterval(t)
    }
  }, [paused, filter, limit, prefs.pollMs])

  return (
    <section className="flex h-full min-h-0 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-2 flex items-center gap-2">
        <span className="relative flex size-2.5">
          {!paused && (
            <span className="absolute inline-flex size-full animate-ping rounded-full bg-primary opacity-50" />
          )}
          <span
            className={cn(
              "relative inline-flex size-2.5 rounded-full",
              paused ? "bg-muted-foreground" : "bg-primary",
            )}
          />
        </span>
        <Activity className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">{t("feed.title")}</h2>

        <div className="ml-auto flex items-center gap-1">
          {(Object.keys(filterKeys) as FeedFilter[]).map((f) => (
            <button
              key={f}
              type="button"
              onClick={() => setFilter(f)}
              className={cn(
                "rounded-md border px-2 py-0.5 text-[10px] font-medium transition-colors",
                filter === f
                  ? "border-primary/50 bg-primary/15 text-primary"
                  : "border-border text-muted-foreground hover:bg-muted/40",
              )}
            >
              {t(filterKeys[f])}
            </button>
          ))}
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            title={paused ? t("feed.resumeTitle") : t("feed.pauseTitle")}
            className={cn(
              "inline-flex items-center gap-1 rounded-md border px-2 py-0.5 text-[10px] font-medium transition-colors",
              paused
                ? "border-[var(--gold)]/50 bg-[var(--gold)]/15 text-[var(--gold)]"
                : "border-border text-muted-foreground hover:bg-muted/40",
            )}
          >
            {paused ? <Play className="size-3" aria-hidden /> : <Pause className="size-3" aria-hidden />}
            {paused ? t("feed.paused") : ""}
          </button>
        </div>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin">
        {events === null ? (
          <p className="py-4 text-center text-xs text-muted-foreground">{t("common.loading")}</p>
        ) : events.length === 0 ? (
          <p className="py-4 text-center text-xs text-muted-foreground">
            {t("feed.empty")}
          </p>
        ) : (
          <ul className="space-y-0.5">
            {events.map((ev) => {
              const meta = metaFor(ev.type, t)
              const color = eventColor(ev)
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
                      // Alarm satırı akışta kaybolmasın: kalıcı zemin + kenar.
                      ev.type === "alert" && "bg-destructive/15",
                    )}
                    style={{
                      borderLeftColor:
                        ev.type === "alert" || sev === "critical" || sev === "high"
                          ? color
                          : "transparent",
                    }}
                    title={ev.pid ? t("feed.openDetail") : undefined}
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
                    <NoveltyBadge
                      state={ev.fields?.novelty}
                      shadowSeverity={ev.fields?.shadow_severity}
                    />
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
                      {eventMessage(ev, t)}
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
