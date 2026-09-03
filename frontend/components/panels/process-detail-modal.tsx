"use client"

// Süreç detay modal'ı: seçili PID'in tüm event geçmişini tam zaman
// damgalarıyla (tarih + saat + ms) ve kaynak alanlarıyla gösterir.
// Sağ paneldeki kısa özetin "büyütülmüş" hali.

import { useEffect, useState } from "react"
import { X, History, Fingerprint } from "lucide-react"
import {
  getEvents,
  isZombie,
  normalizeSeverity,
  sevBadgeStyle,
  sortedChildren,
  totalSyscalls,
  type Alert,
  type EmbraEvent,
  type ProcessNode,
} from "@/lib/api"
import { alertMessage, eventColor, eventMessage, fmtTimestamp, metaFor } from "@/lib/events"
import { useI18n, sevKey } from "@/lib/i18n"
import { NoveltyBadge } from "@/components/panels/novelty-badge"

function Meta({ label, value }: { label: string; value: string }) {
  return (
    <div className="rounded-lg border border-border bg-background/50 px-3 py-2">
      <p className="text-[10px] uppercase tracking-wide text-muted-foreground">{label}</p>
      <p className="truncate font-mono text-xs text-foreground" title={value}>
        {value}
      </p>
    </div>
  )
}

export function ProcessDetailModal({
  pid,
  node,
  alerts,
  onClose,
}: {
  pid: number
  node: ProcessNode | null // null → süreç bitmiş, yalnız geçmiş gösterilir
  alerts: Alert[]
  onClose: () => void
}) {
  const { t } = useI18n()
  const [events, setEvents] = useState<EmbraEvent[] | null>(null)

  useEffect(() => {
    let alive = true
    const load = () =>
      getEvents({ pid, limit: 200 })
        .then((e) => alive && setEvents(e))
        .catch(() => alive && setEvents([]))
    load()
    const t = setInterval(load, 5000)
    return () => {
      alive = false
      clearInterval(t)
    }
  }, [pid])

  // Escape ile kapat
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose()
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [onClose])

  // En son exec event'inden binary + argv yakala (varsa).
  const lastExec = events?.find((e) => e.type === "process_exec")
  const title = node?.name ?? lastExec?.comm ?? `PID ${pid}`

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
    >
      <div
        className="flex max-h-[85vh] w-full max-w-3xl flex-col rounded-2xl border border-border bg-card shadow-2xl"
        onClick={(e) => e.stopPropagation()}
      >
        {/* Başlık */}
        <div className="flex items-center gap-2 border-b border-border px-5 py-4">
          <Fingerprint className="size-4 text-primary" aria-hidden />
          <h2 className="font-mono text-sm font-semibold text-foreground">
            {title} <span className="text-muted-foreground">[PID {pid}]</span>
          </h2>
          {node && isZombie(node) && (
            <span className="rounded-full bg-destructive/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-destructive">
              {t("tree.zombieTag")}
            </span>
          )}
          {!node && (
            <span className="rounded-full bg-muted px-2 py-0.5 text-[10px] font-semibold uppercase text-muted-foreground">
              {t("modal.ended")}
            </span>
          )}
          <button
            type="button"
            onClick={onClose}
            className="ml-auto rounded-md p-1.5 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
            aria-label={t("modal.close")}
          >
            <X className="size-4" aria-hidden />
          </button>
        </div>

        <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin p-5">
          {/* Metaveri kartları — süreç canlıysa /proc verisi, değilse
              event geçmişinden kalanlar */}
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            <Meta
              label="PID / PPID"
              value={node ? `${node.pid} / ${node.ppid}` : `${pid} / ${lastExec?.ppid ?? "—"}`}
            />
            <Meta label={t("common.user")} value={node?.user ?? lastExec?.user ?? "—"} />
            <Meta label={t("common.status")} value={node?.state ?? t("modal.endedState")} />
            <Meta label={t("modal.children")} value={node ? String(sortedChildren(node).length) : "—"} />
            <Meta
              label={t("modal.totalSyscall")}
              value={node ? totalSyscalls(node).toLocaleString() : "—"}
            />
            <Meta label="Binary" value={lastExec?.binary || "—"} />
          </div>
          {lastExec?.message && lastExec.message !== lastExec.binary && (
            <div className="mt-2 rounded-lg border border-border bg-background/50 px-3 py-2">
              <p className="text-[10px] uppercase tracking-wide text-muted-foreground">{t("modal.cmdline")}</p>
              <p className="break-all font-mono text-xs text-foreground">{lastExec.message}</p>
            </div>
          )}

          {/* Alarmlar */}
          {alerts.length > 0 && (
            <div className="mt-4">
              <h3 className="mb-2 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
                {t("modal.alerts")} ({alerts.length})
              </h3>
              <ul className="space-y-1.5">
                {alerts.map((a, i) => {
                  return (
                    <li key={i} className="flex items-start gap-2 text-xs text-muted-foreground">
                      <span
                        className="shrink-0 rounded px-1.5 py-0.5 text-[10px] font-semibold"
                        style={sevBadgeStyle[normalizeSeverity(a.severity)]}
                      >
                        {a.source.toUpperCase()}
                      </span>
                      {alertMessage(a, t)}
                    </li>
                  )
                })}
              </ul>
            </div>
          )}

          {/* Tam zaman çizelgesi */}
          <div className="mt-4">
            <h3 className="mb-2 flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-muted-foreground">
              <History className="size-3.5" aria-hidden />
              {t("modal.history")} {events ? `(${events.length})` : ""}
            </h3>
            {events === null ? (
              <p className="text-xs text-muted-foreground">{t("common.loading")}</p>
            ) : events.length === 0 ? (
              <p className="text-xs text-muted-foreground">
                {t("ctx.noEvents")}
              </p>
            ) : (
              <ul className="divide-y divide-border/60">
                {events.map((ev) => {
                  const meta = metaFor(ev.type, t)
                  const color = eventColor(ev)
                  // uid dahili alan; gösterilecek alanlar kaynak-özgü olanlar
                  const fields = Object.entries(ev.fields ?? {}).filter(([k]) => k !== "uid")
                  return (
                    <li key={ev.id} className="py-2">
                      <div className="flex flex-wrap items-center gap-2 text-xs">
                        <span className="font-mono text-[11px] text-muted-foreground">
                          {fmtTimestamp(ev.time)}
                        </span>
                        <span
                          className="rounded px-1.5 py-0.5 text-[9px] font-semibold"
                          title={meta.desc}
                          style={{
                            backgroundColor: `color-mix(in oklab, ${color} 16%, transparent)`,
                            color,
                          }}
                        >
                          {meta.label}
                        </span>
                        {ev.severity && ev.severity !== "info" && (
                          <span
                            className="rounded px-1.5 py-0.5 text-[9px] font-semibold"
                            style={sevBadgeStyle[normalizeSeverity(ev.severity)]}
                          >
                            {t(sevKey(normalizeSeverity(ev.severity)))}
                          </span>
                        )}
                        <NoveltyBadge
                          state={ev.fields?.novelty}
                          shadowSeverity={ev.fields?.shadow_severity}
                        />
                        <span className="min-w-0 break-all font-mono text-foreground/90">
                          {eventMessage(ev, t)}
                        </span>
                      </div>
                      {fields.length > 0 && (
                        <div className="mt-1 flex flex-wrap gap-1.5 pl-1">
                          {fields.map(([k, v]) => (
                            <span
                              key={k}
                              className="rounded bg-muted/50 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
                            >
                              {k}=<span className="text-foreground/80">{v}</span>
                            </span>
                          ))}
                        </div>
                      )}
                    </li>
                  )
                })}
              </ul>
            )}
          </div>
        </div>
      </div>
    </div>
  )
}
