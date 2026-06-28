"use client"

// Davranış profilleri paneli: motor öğreniyor mu / hazır mı / kapalı mı,
// ne kadar kaldı, hangi süreç için hangi syscall'lar "normal" öğrenildi ve
// kullanıcı onayıyla neler eklendi — hepsi tek yerde. Profiller
// baseline.json olarak dışa aktarılıp (yedek/taşıma) geri yüklenebilir;
// içe aktarma tespit davranışını değiştirdiği için token ister.

import { useCallback, useEffect, useMemo, useRef, useState } from "react"
import {
  Fingerprint,
  Search,
  ChevronRight,
  BadgeCheck,
  Download,
  Upload,
  RotateCcw,
  X,
} from "lucide-react"
import { cn } from "@/lib/utils"
import {
  baselineExportUrl,
  getBaseline,
  importBaseline,
  resetBaseline,
  unapproveBaseline,
  validToken,
  type BaselineStatus,
} from "@/lib/api"
import { useI18n } from "@/lib/i18n"
import { ConfirmDialog } from "@/components/panels/confirm-dialog"

function fmtClock(sec: number) {
  const m = Math.floor(sec / 60)
  const s = sec % 60
  return `${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")}`
}

export function BaselinePanel({ token }: { token: string }) {
  const { t, prefs } = useI18n()
  const [status, setStatus] = useState<BaselineStatus | null>(null)
  const [failed, setFailed] = useState(false)
  const [search, setSearch] = useState("")
  const [open, setOpen] = useState<Set<string>>(new Set())
  const [importMode, setImportMode] = useState<"replace" | "add">("replace")
  const [msg, setMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)

  const load = useCallback(
    () =>
      getBaseline()
        .then((s) => {
          setStatus(s)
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

  // Yeniden öğrenme: tüm profiller silinir, öğrenme penceresi baştan işler
  // (onaylar korunur). Geri alınamaz — onay diyaloğu + token ister.
  const [resetOpen, setResetOpen] = useState(false)
  const onReset = () => {
    const tk = token.trim()
    if (!tk) return setMsg({ ok: false, text: t("page.noToken") })
    if (!validToken(tk)) return setMsg({ ok: false, text: t("page.badToken") })
    setResetOpen(true)
  }
  const doReset = async () => {
    setResetOpen(false)
    try {
      const r = await resetBaseline(token.trim())
      setMsg({ ok: r.success, text: r.message || t("page.noHttp") })
      if (r.success) load()
    } catch (e) {
      setMsg({ ok: false, text: `${t("page.reqFail")} ${e}` })
    }
  }

  // Onay kaldırma: yanlış verilen bir onayı geri al — syscall yeniden sapma
  // olarak raporlanır. Token ister (tespit davranışını değiştirir).
  const onUnapprove = async (process: string, syscall: string) => {
    const tk = token.trim()
    if (!tk) return setMsg({ ok: false, text: t("page.noToken") })
    if (!validToken(tk)) return setMsg({ ok: false, text: t("page.badToken") })
    try {
      const r = await unapproveBaseline(process, [syscall], tk)
      setMsg({ ok: r.success, text: r.message || t("page.noHttp") })
      if (r.success) load()
    } catch (e) {
      setMsg({ ok: false, text: `${t("page.reqFail")} ${e}` })
    }
  }

  const onImportFile = async (file: File) => {
    const tk = token.trim()
    if (!tk) return setMsg({ ok: false, text: t("page.noToken") })
    if (!validToken(tk)) return setMsg({ ok: false, text: t("page.badToken") })
    try {
      const text = await file.text()
      const r = await importBaseline(text, importMode, tk)
      setMsg({ ok: r.success, text: r.message || t("page.noHttp") })
      if (r.success) load()
    } catch (e) {
      setMsg({ ok: false, text: `${t("page.reqFail")} ${e}` })
    }
  }

  const total = status?.learning_total_sec ?? 0
  const elapsed = status?.learning_elapsed_sec ?? 0
  const pct = total > 0 ? Math.min(100, Math.round((elapsed / total) * 100)) : 0
  const remainingMin = Math.max(0, Math.ceil((total - elapsed) / 60))
  const disabled = status ? !status.enabled : false

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-1 flex flex-wrap items-center gap-2">
        <Fingerprint className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">{t("base.title")}</h2>
        {status && (
          <span
            className="rounded-full px-2 py-0.5 text-[10px] font-semibold tracking-wide"
            style={
              disabled
                ? { backgroundColor: "#fee2e2", color: "#b91c1c" }
                : status.ready
                  ? { backgroundColor: "#dcfce7", color: "#15803d" }
                  : { backgroundColor: "#fef3c7", color: "#b45309" }
            }
          >
            {disabled ? t("base.disabled") : status.ready ? t("base.ready") : t("base.learning")}
          </span>
        )}
        {status?.persisted && !disabled && (
          <span className="hidden text-[10px] text-muted-foreground xl:inline">
            · {t("base.persisted")}
          </span>
        )}

        {/* Dışa / içe aktarma: profil taşınabilir bir varlıktır. */}
        <div className="ml-auto flex flex-wrap items-center gap-1.5">
          <button
            type="button"
            onClick={onReset}
            title={t("base.relearnTitle")}
            className="inline-flex items-center gap-1 rounded-md border border-destructive/40 px-2 py-1 text-[11px] font-medium text-destructive transition-colors hover:bg-destructive/10"
          >
            <RotateCcw className="size-3" aria-hidden />
            {t("base.relearn")}
          </button>
          <a
            href={baselineExportUrl()}
            download="baseline.json"
            title={t("base.exportTitle")}
            className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-[11px] font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            <Download className="size-3" aria-hidden />
            {t("base.export")}
          </a>
          <div className="flex items-center overflow-hidden rounded-md border border-border text-[10px]">
            {(["replace", "add"] as const).map((m) => (
              <button
                key={m}
                type="button"
                onClick={() => setImportMode(m)}
                title={m === "replace" ? t("base.importReplaceDesc") : t("base.importAddDesc")}
                className={cn(
                  "px-2 py-1 font-medium transition-colors",
                  importMode === m
                    ? "bg-primary/15 text-primary"
                    : "text-muted-foreground hover:bg-muted/40",
                )}
              >
                {m === "replace" ? t("base.importReplace") : t("base.importAdd")}
              </button>
            ))}
          </div>
          <button
            type="button"
            onClick={() => fileRef.current?.click()}
            title={t("base.importTitle")}
            className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-[11px] font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            <Upload className="size-3" aria-hidden />
            {t("base.import")}
          </button>
          <input
            ref={fileRef}
            type="file"
            accept="application/json,.json"
            className="hidden"
            onChange={(e) => {
              const f = e.target.files?.[0]
              if (f) onImportFile(f)
              e.target.value = "" // aynı dosya tekrar seçilebilsin
            }}
          />
        </div>
      </div>

      <div className="mb-1 flex items-center gap-2">
        <span className="font-mono text-[11px] text-muted-foreground">
          {procs.length} {t("base.procs")}
        </span>
        {msg && (
          <span className={cn("text-[11px]", msg.ok ? "text-[#15803d]" : "text-destructive")}>
            {msg.text}
          </span>
        )}
      </div>

      {failed && <p className="mb-2 text-xs text-destructive">{t("base.err")}</p>}

      {disabled && (
        <p className="mb-3 max-w-prose rounded-lg border border-destructive/30 bg-destructive/10 p-3 text-[11px] leading-relaxed text-foreground/90">
          {t("base.disabledDesc")}
        </p>
      )}
      {status && !status.ready && !disabled && (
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
      {status?.ready && !disabled && (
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
                      {syscalls.map((s) =>
                        approved.has(s) ? (
                          <span
                            key={s}
                            title={t("base.approvedTag")}
                            className="inline-flex items-center gap-1.5 rounded-md border border-[#86efac] bg-[#dcfce7] py-0.5 pl-1.5 pr-1 font-mono text-[10px] text-[#15803d]"
                          >
                            {s}
                            <button
                              type="button"
                              onClick={() => onUnapprove(p.name, s)}
                              title={t("base.unapprove")}
                              aria-label={t("base.unapprove")}
                              className="grid size-3.5 place-items-center rounded-full bg-[#15803d]/20 text-[#15803d] transition-colors hover:bg-destructive hover:text-destructive-foreground"
                            >
                              <X className="size-2.5" strokeWidth={3} aria-hidden />
                            </button>
                          </span>
                        ) : (
                          <span
                            key={s}
                            className="rounded-md border border-border bg-background/60 px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground"
                          >
                            {s}
                          </span>
                        ),
                      )}
                    </div>
                  )}
                </li>
              )
            })}
          </ul>
        )}
      </div>

      <ConfirmDialog
        open={resetOpen}
        title={t("base.relearn")}
        text={t("base.relearnConfirm")}
        confirmLabel={t("base.relearn")}
        danger
        onConfirm={doReset}
        onCancel={() => setResetOpen(false)}
      />
    </section>
  )
}
