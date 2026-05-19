"use client"

// Tehdit istihbaratı paneli: feed durumu (kaynak, IOC sayısı, son indirme,
// varsa hata) ve lokal IP sorgusu. Sorgu tamamen lokaldir — hiçbir hedef
// dış servise gönderilmez.

import { useCallback, useEffect, useState } from "react"
import {
  Radar,
  Search,
  ShieldX,
  ShieldAlert,
  ShieldCheck,
  CircleAlert,
  ChevronRight,
  Rss,
} from "lucide-react"
import { cn } from "@/lib/utils"
import { getThreat, lookupThreat, type ThreatLookup, type ThreatReport } from "@/lib/api"
import { useI18n } from "@/lib/i18n"

function fmtDate(s?: string) {
  if (!s) return "—"
  const d = new Date(s)
  if (isNaN(d.getTime()) || d.getFullYear() < 2000) return "—"
  return d.toLocaleString("tr-TR", { hour12: false })
}

function Stat({ label, value }: { label: string; value: React.ReactNode }) {
  return (
    <div className="rounded-lg border border-border bg-background/60 p-3">
      <p className="text-[11px] text-muted-foreground">{label}</p>
      <p className="mt-1 font-mono text-lg font-semibold text-foreground">{value}</p>
    </div>
  )
}

export function ThreatIntelPanel() {
  const { t, prefs } = useI18n()
  const [report, setReport] = useState<ThreatReport | null>(null)
  const [failed, setFailed] = useState(false)
  const [ip, setIp] = useState("")
  const [result, setResult] = useState<ThreatLookup | null>(null)
  const [looking, setLooking] = useState(false)
  const [srcOpen, setSrcOpen] = useState(false)

  const load = useCallback(
    () =>
      getThreat()
        .then((r) => {
          setReport(r)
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

  const onLookup = async () => {
    const q = ip.trim()
    if (!q) return
    setLooking(true)
    try {
      setResult(await lookupThreat(q))
    } catch {
      setResult({ ip: q, status: "error", note: t("intel.lookupFail") })
    } finally {
      setLooking(false)
    }
  }

  const feed = report?.feed

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-3 flex items-center gap-2">
        <Radar className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">{t("intel.title")}</h2>
        {feed?.last_error && (
          <span
            className="rounded-full px-2 py-0.5 text-[10px] font-semibold tracking-wide"
            style={{ backgroundColor: "#fef3c7", color: "#b45309" }}
          >
            {t("intel.degraded")}
          </span>
        )}
      </div>

      {failed && <p className="mb-2 text-xs text-destructive">{t("intel.err")}</p>}

      <div className="mb-4 grid grid-cols-2 gap-3 lg:grid-cols-4">
        <Stat label={t("intel.total")} value={report ? report.total.toLocaleString("tr-TR") : "…"} />
        <Stat
          label={t("intel.ips")}
          value={feed ? (feed.count - (feed.domains ?? 0)).toLocaleString("tr-TR") : "—"}
        />
        <Stat
          label={t("intel.domains")}
          value={feed ? (feed.domains ?? 0).toLocaleString("tr-TR") : "—"}
        />
        <Stat label={t("intel.lastFetch")} value={fmtDate(feed?.fetched_at)} />
      </div>

      {feed?.last_error && (
        <p className="mb-3 flex items-start gap-1.5 rounded-lg border border-[#fcd34d] bg-[#fef3c7]/40 p-2.5 text-[11px] leading-relaxed text-foreground/90">
          <CircleAlert className="mt-0.5 size-3.5 shrink-0" style={{ color: "#b45309" }} aria-hidden />
          <span className="break-all">{feed.last_error}</span>
        </p>
      )}

      {feed && (feed.sources?.length ?? 0) > 0 && (
        <div className="mb-4 rounded-lg border border-border bg-background/60">
          <button
            type="button"
            onClick={() => setSrcOpen((v) => !v)}
            title={t("intel.sourceList")}
            className="flex w-full items-center gap-2 px-3 py-2 text-left transition-colors hover:bg-muted/40"
          >
            <ChevronRight
              className={cn(
                "size-3.5 shrink-0 text-muted-foreground transition-transform",
                srcOpen && "rotate-90",
              )}
              aria-hidden
            />
            <Rss className="size-3.5 text-primary" aria-hidden />
            <span className="text-xs font-medium text-foreground">
              {t("intel.sources")}
            </span>
            <span className="ml-auto font-mono text-[11px] text-muted-foreground">
              {feed.sources!.length}
            </span>
          </button>
          {srcOpen && (
            <ul className="divide-y divide-border/60 border-t border-border/60">
              {feed.sources!.map((s) => (
                <li key={s.name} className="flex items-center gap-2 px-3 py-1.5">
                  <span className="text-xs text-foreground/90">{s.name}</span>
                  {s.error && (
                    <span title={s.error}>
                      <CircleAlert className="size-3" style={{ color: "#b45309" }} aria-hidden />
                    </span>
                  )}
                  <span className="ml-auto font-mono text-[11px] text-muted-foreground">
                    {s.count > 0 ? s.count.toLocaleString("tr-TR") : "—"}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </div>
      )}

      {/* Lokal IP sorgusu */}
      <div className="rounded-lg border border-border bg-background/60 p-3">
        <div className="flex items-center gap-2">
          <label className="flex flex-1 items-center gap-2 rounded-lg border border-border bg-card px-2.5 py-1.5">
            <Search className="size-3.5 text-muted-foreground" aria-hidden />
            <input
              value={ip}
              onChange={(e) => setIp(e.target.value)}
              onKeyDown={(e) => e.key === "Enter" && onLookup()}
              className="w-full bg-transparent font-mono text-xs text-foreground outline-none"
            />
          </label>
          <button
            type="button"
            onClick={onLookup}
            disabled={looking || !ip.trim()}
            className="rounded-md border border-primary/50 bg-primary/15 px-3 py-1.5 text-xs font-medium text-primary transition-colors hover:bg-primary/25 disabled:opacity-50"
          >
            {t("intel.lookup")}
          </button>
        </div>
        {result && (
          <div className="mt-3 flex items-center gap-2 text-xs">
            <code className="rounded bg-card px-1.5 py-0.5 font-mono text-foreground">
              {result.ip}
            </code>
            {result.status === "malicious" && (
              <span className="inline-flex items-center gap-1 font-semibold text-destructive">
                <ShieldX className="size-3.5" aria-hidden /> {t("net.cellMalicious")}
              </span>
            )}
            {result.status === "suspicious" && (
              <span className="inline-flex items-center gap-1" style={{ color: "var(--gold)" }}>
                <ShieldAlert className="size-3.5" aria-hidden /> {t("net.cellSuspicious")}
              </span>
            )}
            {result.status === "clean" && (
              <span
                className="inline-flex items-center gap-1"
                style={{ color: "var(--blueberry-skin)" }}
              >
                <ShieldCheck className="size-3.5" aria-hidden /> {t("net.cellClean")}
              </span>
            )}
            {result.status === "error" && (
              <span className="text-destructive">{result.note}</span>
            )}
            {result.status !== "error" && result.note && (
              <span className={cn("text-muted-foreground")}>· {result.note}</span>
            )}
          </div>
        )}
      </div>
    </section>
  )
}
