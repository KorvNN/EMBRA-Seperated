"use client"

// Baseline görünürlük paneli: motor öğreniyor mu / hazır mı, ne kadar
// kaldı, hangi süreç için hangi syscall'lar "normal" öğrenildi ve
// kullanıcı onayıyla neler eklendi — hepsi tek yerde. Kullanıcı
// "baseline çalışıyor mu?" sorusunu artık alarm yiyerek öğrenmez.

import { useEffect, useMemo, useState } from "react"
import { Fingerprint, Search, ChevronRight, BadgeCheck } from "lucide-react"
import { cn } from "@/lib/utils"
import { getBaseline, type BaselineStatus } from "@/lib/api"
import { useI18n } from "@/lib/i18n"

function fmtClock(sec: number) {
  const m = Math.floor(sec / 60)
  const s = sec % 60
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`
}

export function BaselinePanel() {
  const { t, prefs } = useI18n()
  const [status, setStatus] = useState<BaselineStatus | null>(null)
  const [failed, setFailed] = useState(false)
  const [search, setSearch] = useState("")
  const [open, setOpen] = useState<Set<string>>(new Set())

  useEffect(() => {
    let stop = false
    const load = () =>
      getBaseline()
        .then((s) => {
          if (!stop) {
            setStatus(s)
            setFailed(false)
          }
        })
        .catch(() => !stop && setFailed(true))
    load()
    const timer = setInterval(load, prefs.pollMs)
    return () => {
      stop = true
      clearInterval(timer)
    }
  }, [prefs.pollMs])

  const procs = useMemo(() => {
    const all = status?.processes ?? []
    const term = search.trim().toLowerCase()
    return term ? all.filter((p) => p.name.toLowerCase().includes(term)) : all
  }, [status, search])

  const toggle = (name: string) =>
    setOpen((prev) => {
      const next = new Set(prev)
      if (next.has(name)) next.delete(name)
      else next.add(name)
      return next
    })

  const total = status?.learning_total_sec ?? 0
  const elapsed = status?.learning_elapsed_sec ?? 0
  const pct = total > 0 ? Math.min(100, Math.round((elapsed / total) * 100)) : 0
  const remainingMin = Math.max(0, Math.ceil((total - elapsed) / 60))

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-1 flex flex-wrap items-center gap-2">
        <Fingerprint className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">{t("base.title")}</h2>
        {status && (
          <span
            className="rounded-full px-2 py-0.5 text-[10px] font-semibold tracking-wide"
            style={
              status.ready
                ? { backgroundColor: "#dcfce7", color: "#15803d" }
                : { backgroundColor: "#fef3c7", color: "#b45309" }
            }
          >
            {status.ready ? t("base.ready") : t("base.learning")}
          </span>
        )}
        {status?.persisted && (
          <span className="hidden text-[10px] text-muted-foreground sm:inline">
            · {t("base.persisted")}
          </span>
        )}
        <span className="ml-auto font-mono text-[11px] text-muted-foreground">
          {procs.length} {t("base.procs")}
        </span>
      </div>

      {failed && <p className="mb-2 text-xs text-destructive">{t("base.err")}</p>}

      {status && !status.ready && (
        <div className="mb-3 rounded-lg border border-border bg-background/60 p-3">
          <div className="mb-1.5 flex items-center justify-between font-mono text-[11px] text-muted-foreground">
            <span>
              {fmtClock(elapsed)} / {fmtClock(total)}
            </span>
            <span>{t("base.remaining", { min: remainingMin })}</span>
          </div>
          <div className="h-1.5 overflow-hidden rounded-full bg-muted">
            <div
              className="h-full rounded-full bg-[var(--gold)] transition-[width]"
              style={{ width: `${pct}%` }}
            />
          </div>
          <p className="mt-2 max-w-prose text-[11px] leading-relaxed text-muted-foreground">
            {t("base.learningDesc", { min: Math.round(total / 60) })}
          </p>
        </div>
      )}
      {status?.ready && (
        <p className="mb-3 max-w-prose text-[11px] leading-relaxed text-muted-foreground">
          {t("base.readyDesc")}
        </p>
      )}

      <label className="mb-2 flex items-center gap-2 rounded-lg border border-border bg-background/60 px-2.5 py-1.5">
        <Search className="size-3.5 text-muted-foreground" aria-hidden />
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={t("base.search")}
          className="w-full bg-transparent text-xs text-foreground outline-none placeholder:text-muted-foreground"
        />
      </label>

      <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin">
        {procs.length === 0 ? (
          <p className="py-8 text-center text-sm text-muted-foreground">
            {search.trim() ? t("base.noMatch") : t("base.empty")}
          </p>
        ) : (
          <ul className="divide-y divide-border/60">
            {procs.map((p) => {
              const syscalls = p.syscalls ?? []
              const approved = new Set(p.approved ?? [])
              const expanded = open.has(p.name)
              return (
                <li key={p.name}>
                  <button
                    type="button"
                    onClick={() => toggle(p.name)}
                    title={t("base.rowTitle")}
                    className="flex w-full items-center gap-2 px-2 py-2 text-left transition-colors hover:bg-muted/40"
                  >
                    <ChevronRight
                      className={cn(
                        "size-3.5 shrink-0 text-muted-foreground transition-transform",
                        expanded && "rotate-90",
                      )}
                      aria-hidden
                    />
                    <span className="truncate font-mono text-xs font-semibold text-foreground">
                      {p.name}
                    </span>
                    {approved.size > 0 && (
                      <span
                        className="inline-flex items-center gap-1 rounded-full px-1.5 py-0.5 text-[10px] font-medium"
                        style={{ backgroundColor: "#dcfce7", color: "#15803d" }}
                      >
                        <BadgeCheck className="size-3" aria-hidden />
                        {approved.size} {t("base.approvedTag")}
                      </span>
                    )}
                    <span className="ml-auto shrink-0 font-mono text-[11px] text-muted-foreground">
                      {syscalls.length} {t("base.syscallCount")}
                    </span>
                  </button>
                  {expanded && (
                    <div className="flex flex-wrap gap-1 px-7 pb-2.5">
                      {syscalls.map((s) => (
                        <span
                          key={s}
                          className={cn(
                            "rounded-md border px-1.5 py-0.5 font-mono text-[10px]",
                            approved.has(s)
                              ? "border-[#86efac] bg-[#dcfce7] text-[#15803d]"
                              : "border-border bg-background/60 text-muted-foreground",
                          )}
                          title={approved.has(s) ? t("base.approvedTag") : undefined}
                        >
                          {s}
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
    </section>
  )
}
