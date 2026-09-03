"use client"

import { useCallback, useEffect, useMemo, useState } from "react"
import { BadgeCheck, Fingerprint, RotateCcw, Search, Sparkles } from "lucide-react"
import { cn } from "@/lib/utils"
import {
  approveNovelty,
  getNovelty,
  resetNovelty,
  unapproveNovelty,
  validToken,
  type NoveltyBehavior,
  type NoveltyState,
  type NoveltyView,
  type ScoringModeStatus,
} from "@/lib/api"
import { useI18n } from "@/lib/i18n"
import { ConfirmDialog } from "@/components/panels/confirm-dialog"
import { NoveltyBadge } from "@/components/panels/novelty-badge"

const states: NoveltyState[] = ["novel", "learning", "normal", "unknown", "disabled", "error"]

function fmtDate(value: string) {
  const date = new Date(value)
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString()
}

function behaviorID(b: NoveltyBehavior) {
  return `${b.key.fp}\u0000${b.key.class}\u0000${b.key.qualifier}`
}

export function NoveltyPanel({ token, scoring }: { token: string; scoring: ScoringModeStatus | null }) {
  const { t, prefs } = useI18n()
  const [view, setView] = useState<NoveltyView | null>(null)
  const [failed, setFailed] = useState(false)
  const [search, setSearch] = useState("")
  const [busy, setBusy] = useState("")
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [resetOpen, setResetOpen] = useState(false)

  const load = useCallback(
    () =>
      getNovelty()
        .then((next) => {
          setView(next)
          setFailed(false)
        })
        .catch(() => setFailed(true)),
    [],
  )

  useEffect(() => {
    load()
    const timer = setInterval(load, prefs.pollMs)
    return () => clearInterval(timer)
  }, [load, prefs.pollMs])

  const behaviors = useMemo(() => {
    const term = search.trim().toLowerCase()
    const all = view?.behaviors ?? []
    if (!term) return all
    return all.filter((b) =>
      [b.key.fp, b.key.class, b.key.qualifier, b.state].some((v) =>
        v.toLowerCase().includes(term),
      ),
    )
  }, [search, view])

  const stateCounts = useMemo(() => {
    const counts = Object.fromEntries(states.map((state) => [state, 0])) as Record<NoveltyState, number>
    for (const behavior of view?.behaviors ?? []) counts[behavior.state]++
    return counts
  }, [view])

  const requireToken = () => {
    const tk = token.trim()
    if (!tk) {
      setMsg({ ok: false, text: t("page.noToken") })
      return null
    }
    if (!validToken(tk)) {
      setMsg({ ok: false, text: t("page.badToken") })
      return null
    }
    return tk
  }

  const approve = async (behavior: NoveltyBehavior, qualifier: string) => {
    const tk = requireToken()
    if (!tk) return
    const id = `${behaviorID(behavior)}\u0000${qualifier}`
    setBusy(id)
    try {
      const r = await approveNovelty(behavior.key.fp, behavior.key.class, qualifier, tk)
      setMsg({ ok: r.success, text: r.message || t("page.noHttp") })
      if (r.success) await load()
    } catch (e) {
      setMsg({ ok: false, text: `${t("page.reqFail")} ${e}` })
    } finally {
      setBusy("")
    }
  }

  const unapprove = async (behavior: NoveltyBehavior) => {
    const tk = requireToken()
    if (!tk) return
    const id = `${behaviorID(behavior)}\u0000unapprove`
    setBusy(id)
    try {
      const r = await unapproveNovelty(
        behavior.key.fp,
        behavior.key.class,
        behavior.key.qualifier,
        tk,
      )
      setMsg({ ok: r.success, text: r.message || t("page.noHttp") })
      if (r.success) await load()
    } catch (e) {
      setMsg({ ok: false, text: `${t("page.reqFail")} ${e}` })
    } finally {
      setBusy("")
    }
  }

  const requestReset = () => {
    if (requireToken()) setResetOpen(true)
  }

  const doReset = async () => {
    setResetOpen(false)
    const tk = requireToken()
    if (!tk) return
    setBusy("reset")
    try {
      const r = await resetNovelty(tk)
      setMsg({ ok: r.success, text: r.message || t("page.noHttp") })
      if (r.success) await load()
    } catch (e) {
      setMsg({ ok: false, text: `${t("page.reqFail")} ${e}` })
    } finally {
      setBusy("")
    }
  }

  const health = view?.health
  const unhealthy = health?.status === "error" || health?.status === "corrupt"

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-1 flex flex-wrap items-center gap-2">
        <Sparkles className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">{t("novelty.title")}</h2>
        {health && (
          <span
            className={cn(
              "rounded-full px-2 py-0.5 text-[10px] font-semibold",
              unhealthy
                ? "bg-destructive/15 text-destructive"
                : health.status === "disabled"
                  ? "bg-muted text-muted-foreground"
                  : "bg-[#dcfce7] text-[#15803d]",
            )}
          >
            {health.status.toUpperCase()}
          </span>
        )}
        <button
          type="button"
          onClick={requestReset}
          disabled={busy !== ""}
          title={t("novelty.resetTitle")}
          className="ml-auto inline-flex items-center gap-1 rounded-md border border-destructive/40 px-2 py-1 text-[11px] font-medium text-destructive transition-colors hover:bg-destructive/10 disabled:opacity-50"
        >
          <RotateCcw className="size-3" aria-hidden />
          {t("novelty.reset")}
        </button>
      </div>

      <p
        className={cn(
          "mb-3 max-w-3xl rounded-lg border p-2.5 text-[11px] leading-relaxed",
          scoring?.state === "active"
            ? "border-destructive/30 bg-destructive/10 text-foreground"
            : scoring?.state === "fallback"
              ? "border-[var(--gold)]/40 bg-[var(--gold)]/10 text-foreground"
              : "border-border bg-background/40 text-muted-foreground",
        )}
      >
        {t(
          scoring?.state === "active"
            ? "novelty.activeDesc"
            : scoring?.state === "warming"
              ? "novelty.warmingDesc"
              : scoring?.state === "fallback"
                ? "novelty.fallbackDesc"
                : "novelty.shadowDesc",
          scoring?.state === "warming"
            ? { seconds: scoring.warmup_remaining_seconds ?? 0 }
            : scoring?.state === "fallback"
              ? { reason: scoring.reason ?? "unknown" }
              : undefined,
        )}
      </p>

      {failed && <p className="mb-2 text-xs text-destructive">{t("novelty.fetchError")}</p>}
      {unhealthy && (
        <p className="mb-3 rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-[11px] text-destructive">
          {health?.error || t("novelty.storeError")}
        </p>
      )}
      {msg && (
        <p className={cn("mb-2 text-[11px]", msg.ok ? "text-[#15803d]" : "text-destructive")}>
          {msg.text}
        </p>
      )}

      {health && (
        <div className="mb-3 grid grid-cols-2 gap-2 sm:grid-cols-4 xl:grid-cols-6">
          <Summary label={t("novelty.fingerprints")} value={health.fingerprints} />
          <Summary label={t("novelty.behaviors")} value={health.behaviors} />
          <Summary label={t("novelty.pending")} value={health.pending} />
          <Summary label={t("novelty.novelCount")} value={stateCounts.novel} />
          <Summary label={t("novelty.learningCount")} value={stateCounts.learning} />
          <Summary label={t("novelty.evictions")} value={health.evictions} />
        </div>
      )}

      <label className="mb-2 flex items-center gap-2 rounded-lg border border-border bg-background/60 px-2.5 py-1.5">
        <Search className="size-3.5 text-muted-foreground" aria-hidden />
        <input
          value={search}
          onChange={(e) => setSearch(e.target.value)}
          placeholder={t("novelty.search")}
          className="w-full bg-transparent text-xs text-foreground outline-none placeholder:text-muted-foreground"
        />
        <span className="shrink-0 font-mono text-[10px] text-muted-foreground">
          {behaviors.length} / {view?.behaviors.length ?? 0}
        </span>
      </label>

      <div className="min-h-0 flex-1 overflow-auto scrollbar-thin">
        {view === null && !failed ? (
          <p className="py-8 text-center text-sm text-muted-foreground">{t("common.loading")}</p>
        ) : behaviors.length === 0 ? (
          <p className="py-8 text-center text-sm text-muted-foreground">
            {search.trim() ? t("novelty.noMatch") : t("novelty.empty")}
          </p>
        ) : (
          <table className="w-full min-w-[900px] text-left text-[11px]">
            <thead className="sticky top-0 z-10 bg-card text-[10px] uppercase tracking-wide text-muted-foreground">
              <tr className="border-b border-border">
                <th className="px-2 py-2 font-medium">{t("novelty.state")}</th>
                <th className="px-2 py-2 font-medium">{t("novelty.fingerprint")}</th>
                <th className="px-2 py-2 font-medium">{t("novelty.class")}</th>
                <th className="px-2 py-2 font-medium">{t("novelty.qualifier")}</th>
                <th className="px-2 py-2 text-right font-medium">{t("novelty.observations")}</th>
                <th className="px-2 py-2 text-right font-medium">{t("novelty.generations")}</th>
                <th className="px-2 py-2 font-medium">{t("novelty.lastSeen")}</th>
                <th className="px-2 py-2 text-right font-medium">{t("novelty.actions")}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-border/60">
              {behaviors.map((behavior) => {
                const rowID = behaviorID(behavior)
                return (
                  <tr key={rowID} className="hover:bg-muted/20">
                    <td className="px-2 py-2"><NoveltyBadge state={behavior.state} /></td>
                    <td className="max-w-48 px-2 py-2">
                      <span
                        className="flex items-center gap-1 truncate font-mono text-muted-foreground"
                        title={behavior.key.fp}
                      >
                        <Fingerprint className="size-3 shrink-0" aria-hidden />
                        {behavior.key.fp}
                      </span>
                    </td>
                    <td className="px-2 py-2 font-mono text-foreground">{behavior.key.class}</td>
                    <td className="max-w-72 break-all px-2 py-2 font-mono text-foreground/80">
                      {behavior.key.qualifier}
                    </td>
                    <td className="px-2 py-2 text-right font-mono">{behavior.count}</td>
                    <td className="px-2 py-2 text-right font-mono">{behavior.generations}</td>
                    <td className="whitespace-nowrap px-2 py-2 font-mono text-muted-foreground">
                      {fmtDate(behavior.last_seen)}
                    </td>
                    <td className="px-2 py-2">
                      <div className="flex justify-end gap-1">
                        {behavior.approved ? (
                          <button
                            type="button"
                            onClick={() => unapprove(behavior)}
                            disabled={busy !== "" || unhealthy}
                            className="inline-flex items-center gap-1 rounded border border-[#86efac] px-1.5 py-1 text-[10px] text-[#15803d] hover:bg-[#dcfce7] disabled:opacity-50"
                            title={t("novelty.unapproveTitle")}
                          >
                            <BadgeCheck className="size-3" aria-hidden />
                            {t("novelty.unapprove")}
                          </button>
                        ) : (
                          <button
                            type="button"
                            onClick={() => approve(behavior, behavior.key.qualifier)}
                            disabled={busy !== "" || unhealthy}
                            className="rounded border border-border px-1.5 py-1 text-[10px] text-muted-foreground hover:bg-muted disabled:opacity-50"
                            title={t("novelty.approveExactTitle")}
                          >
                            {t("novelty.approveExact")}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        )}
      </div>

      <ConfirmDialog
        open={resetOpen}
        title={t("novelty.reset")}
        text={t("novelty.resetConfirm")}
        confirmLabel={t("novelty.reset")}
        danger
        onConfirm={doReset}
        onCancel={() => setResetOpen(false)}
      />
    </section>
  )
}

function Summary({ label, value }: { label: string; value: number }) {
  return (
    <div className="rounded-lg border border-border bg-background/50 px-3 py-2">
      <p className="font-mono text-lg font-semibold text-foreground">{value}</p>
      <p className="text-[10px] text-muted-foreground">{label}</p>
    </div>
  )
}
