"use client"

import { useMemo, useState } from "react"
import { ScrollText, ShieldCheck, PauseCircle, Skull, ChevronUp, ChevronDown, BadgeCheck, Trash2 } from "lucide-react"
import { cn } from "@/lib/utils"
import { normalizeSeverity, sevBadgeStyle, type Alert, type ProcessNode } from "@/lib/api"
import { alertMessage, fmtTime } from "@/lib/events"
import { useI18n, sevKey, type TKey } from "@/lib/i18n"
import { AlertDetailModal } from "@/components/panels/alert-detail-modal"
import { ConfirmDialog } from "@/components/panels/confirm-dialog"

export function SevBadge({ severity }: { severity: string }) {
  const { t } = useI18n()
  const sev = normalizeSeverity(severity)
  // Rozet metni sözlükten hazır büyük harfle gelir — CSS uppercase,
  // lang="tr" yüzünden İngilizce kelimeleri yanlış büyütüyordu (İ sorunu).
  return (
    <span
      className="rounded-full px-2 py-0.5 text-[10px] font-semibold tracking-wide"
      style={sevBadgeStyle[sev]}
    >
      {t(sevKey(sev))}
    </span>
  )
}

// Satırın liste yenilense de sabit kalan kimliği. Aynı PID birden çok
// alarmda görünebildiğinden vurgu PID'e değil bu anahtara bağlanır —
// yoksa bir satıra tıklayınca aynı PID'li tüm satırlar aktifleşiyordu.
function rowKey(a: Alert): string {
  return `${a.source}:${a.pid}:${a.time ?? a.reason}`
}

const sevRank: Record<string, number> = { low: 0, medium: 1, high: 2, critical: 3 }

type SortCol = "sev" | "time" | "process" | "pid" | "user"
type Sort = { col: SortCol; dir: 1 | -1 }

const columns: { col: SortCol; key: TKey }[] = [
  { col: "sev", key: "alerts.severity" },
  { col: "time", key: "common.time" },
  { col: "process", key: "common.process" },
  { col: "pid", key: "common.process" }, // PID etiketi aşağıda sabit yazılır
  { col: "user", key: "common.user" },
]

export function AlertsPanel({
  alerts,
  nodes,
  onSelect,
  onAction,
  onApprove,
  onClear,
  search,
}: {
  alerts: Alert[]
  nodes: Map<number, ProcessNode>
  onSelect: (pid: number) => void
  onAction: (action: "kill" | "suspend" | "resume", pid: number) => void
  onApprove?: (a: Alert) => Promise<{ ok: boolean; text: string }>
  onClear?: () => Promise<{ ok: boolean; text: string }>
  search: string
}) {
  const { t } = useI18n()
  const [clearOpen, setClearOpen] = useState(false)
  const [activeKey, setActiveKey] = useState<string | null>(null)
  // Satıra tıklama alarmın kendi detayını açar (süreç ölse de incelenir).
  const [detail, setDetail] = useState<Alert | null>(null)
  // Onaylanan satırlar (rowKey) + son onay sonucu — timeline alarmları
  // geçmiş kayıt olduğundan satır listeden düşmez, buton "eklendi"ye döner.
  const [approvedKeys, setApprovedKeys] = useState<Set<string>>(new Set())
  const [approveMsg, setApproveMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [clearMsg, setClearMsg] = useState<{ ok: boolean; text: string } | null>(null)
  // null = varsayılan sıralama (aktif süreçler önce, sonra önem + zaman).
  const [sort, setSort] = useState<Sort | null>(null)
  const term = search.trim().toLowerCase()

  // Süreç hâlâ hayatta mı? Ağaçta yoksa ya da zombie'yse aksiyonun anlamı yok.
  const isAlive = (pid: number) => {
    const n = nodes.get(pid)
    return !!n && !(n.state ?? "").includes("Z")
  }
  const isStopped = (pid: number) => (nodes.get(pid)?.state ?? "").includes("T")

  // Başlığa tık: azalan → artan → varsayılana dön.
  const cycleSort = (col: SortCol) =>
    setSort((s) => (s?.col !== col ? { col, dir: -1 } : s.dir === -1 ? { col, dir: 1 } : null))

  const visible = useMemo(() => {
    const filtered = term
      ? alerts.filter((a) =>
          `${a.process} ${a.pid} ${a.user} ${a.reason} ${a.source} ${a.severity}`
            .toLowerCase()
            .includes(term),
        )
      : [...alerts]

    const bySev = (a: Alert, b: Alert) =>
      sevRank[normalizeSeverity(b.severity)] - sevRank[normalizeSeverity(a.severity)]
    const byTime = (a: Alert, b: Alert) => (b.time ?? "").localeCompare(a.time ?? "")

    if (!sort) {
      // Varsayılan: müdahale edilebilir (aktif) süreçler tepede,
      // sonra önem, sonra en yeni.
      return filtered.sort(
        (a, b) =>
          Number(isAlive(b.pid)) - Number(isAlive(a.pid)) || bySev(a, b) || byTime(a, b),
      )
    }
    const { col, dir } = sort
    const cmp = (a: Alert, b: Alert): number => {
      switch (col) {
        case "sev":
          return bySev(a, b)
        case "time":
          return byTime(a, b)
        case "process":
          return a.process.localeCompare(b.process)
        case "pid":
          return a.pid - b.pid
        case "user":
          return a.user.localeCompare(b.user)
      }
    }
    return filtered.sort((a, b) => -dir * cmp(a, b) || byTime(a, b))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [alerts, term, sort, nodes])

  const colLabel = (c: { col: SortCol; key: TKey }) => (c.col === "pid" ? "PID" : t(c.key))

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-3 flex items-center gap-2">
        <ScrollText className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">{t("alerts.title")}</h2>
        <span className="ml-auto font-mono text-[11px] text-muted-foreground">
          {visible.length} {t("common.records")}
        </span>
        {onClear && alerts.length > 0 && (
          <button
            type="button"
            onClick={() => setClearOpen(true)}
            title={t("alerts.clearTitle")}
            className="inline-flex items-center gap-1 rounded-md border border-border px-2 py-1 text-[11px] font-medium text-muted-foreground transition-colors hover:border-destructive/40 hover:bg-destructive/10 hover:text-destructive"
          >
            <Trash2 className="size-3" aria-hidden />
            {t("alerts.clear")}
          </button>
        )}
      </div>
      {approveMsg && (
        <p className={cn("mb-2 text-[11px]", approveMsg.ok ? "text-[#15803d]" : "text-destructive")}>
          {approveMsg.text}
        </p>
      )}
      {clearMsg && (
        <p className={cn("mb-2 text-[11px]", clearMsg.ok ? "text-[#15803d]" : "text-destructive")}>
          {clearMsg.text}
        </p>
      )}

      {visible.length === 0 ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 py-10 text-muted-foreground">
          <ShieldCheck className="size-8" aria-hidden />
          <p className="text-sm">{term ? t("alerts.emptySearch") : t("alerts.empty")}</p>
        </div>
      ) : (
        <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin">
          <table className="w-full border-collapse text-left text-xs">
            {/* z-10: satır içeriği (rozet/buton) sticky başlığın üstüne
                çiziliyordu; alt çizgi border yerine gölgeyle (border-collapse
                + sticky'de border kayar). */}
            <thead className="sticky top-0 z-10 bg-card shadow-[0_1px_0_var(--border)]">
              <tr className="text-muted-foreground">
                {columns.map((c) => (
                  <th key={c.col} className="px-2.5 py-2 font-medium">
                    <button
                      type="button"
                      onClick={() => cycleSort(c.col)}
                      title={t("alerts.sortHint")}
                      className={cn(
                        "inline-flex items-center gap-0.5 transition-colors hover:text-foreground",
                        sort?.col === c.col && "text-foreground",
                      )}
                    >
                      {colLabel(c)}
                      {sort?.col === c.col &&
                        (sort.dir === -1 ? (
                          <ChevronDown className="size-3" aria-hidden />
                        ) : (
                          <ChevronUp className="size-3" aria-hidden />
                        ))}
                    </button>
                  </th>
                ))}
                <th className="px-2.5 py-2 font-medium">{t("alerts.reason")}</th>
                <th className="px-2.5 py-2 font-medium">{t("alerts.action")}</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((a, i) => {
                const alive = isAlive(a.pid)
                const stopped = isStopped(a.pid)
                return (
                  <tr
                    key={`${rowKey(a)}-${i}`}
                    onClick={() => {
                      setActiveKey(rowKey(a))
                      onSelect(a.pid)
                      setDetail(a)
                    }}
                    className={cn(
                      "cursor-pointer border-b border-border/60 transition-colors hover:bg-muted/40",
                      normalizeSeverity(a.severity) === "critical" && "bg-destructive/10",
                      // Sonlanmış süreç: satır hafif soluk — geçmiş kayıt.
                      !alive && "opacity-65",
                      // Seçim: paletle uyumlu yumuşak mavi ton + sol kenar —
                      // metin renkleri okunur kalır.
                      activeKey === rowKey(a) &&
                        "bg-secondary/60 shadow-[inset_2px_0_0_var(--blueberry-skin)]",
                    )}
                  >
                    <td className="px-2.5 py-2">
                      <SevBadge severity={a.severity} />
                    </td>
                    <td className="px-2.5 py-2 font-mono text-muted-foreground">
                      {a.time ? fmtTime(a.time) : "—"}
                    </td>
                    <td className="px-2.5 py-2 font-mono font-semibold text-foreground">
                      {a.process}
                    </td>
                    <td className="px-2.5 py-2 font-mono text-muted-foreground">{a.pid}</td>
                    <td className="px-2.5 py-2 font-mono" style={{ color: "var(--blueberry-skin)" }}>
                      {a.user}
                    </td>
                    <td className="px-2.5 py-2 text-foreground/90">
                      {alertMessage(a, t)}{" "}
                      <span
                        className="text-[10px] font-semibold"
                        style={{
                          color:
                            a.source === "sigma" ? "var(--event-priv)" : "var(--muted-foreground)",
                        }}
                      >
                        {/* Kaynak etiketi sözlükten (baseline → PROFİL vb.);
                            bilinmeyen kaynak olduğu gibi büyütülür. */}
                        [{["sigma", "lolbin", "profile", "baseline", "correlation"].includes(a.source)
                          ? t(`src.${a.source}` as Parameters<typeof t>[0])
                          : a.source.toUpperCase()}]
                      </span>
                      {/* Baseline sapmaları için onay: syscall'lar sürecin
                          normal profiline işlenir, aynı sapma sessizleşir.
                          Süreç ölü olsa da anlamlı — profil ad bazlıdır. */}
                      {onApprove && a.source === "baseline" && a.syscalls.length > 0 && (
                        approvedKeys.has(rowKey(a)) ? (
                          <span className="ml-1.5 inline-flex items-center gap-1 whitespace-nowrap text-[10px] font-medium text-[#15803d]">
                            <BadgeCheck className="size-3" aria-hidden />
                            {t("alerts.approved")}
                          </span>
                        ) : (
                          <button
                            type="button"
                            title={t("alerts.approveTitle")}
                            onClick={async (e) => {
                              e.stopPropagation()
                              const res = await onApprove(a)
                              setApproveMsg(res)
                              if (res.ok)
                                setApprovedKeys((prev) => new Set(prev).add(rowKey(a)))
                            }}
                            className="ml-1.5 inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-[#86efac] bg-[#dcfce7] px-1.5 py-0.5 text-[10px] font-medium text-[#15803d] transition-colors hover:bg-[#bbf7d0]"
                          >
                            <BadgeCheck className="size-3" aria-hidden />
                            {t("alerts.approve")}
                          </button>
                        )
                      )}
                    </td>
                    <td className="px-2.5 py-2">
                      {!alive ? (
                        <span className="text-[10px] font-medium tracking-wide text-muted-foreground">
                          {t("act.ended")}
                        </span>
                      ) : (
                        <div className="flex flex-nowrap gap-1.5">
                          {stopped ? (
                            <span
                              className="inline-flex items-center rounded-md px-2 py-1 text-[11px] font-medium"
                              style={{ color: "var(--gold)" }}
                            >
                              {t("act.suspended")}
                            </span>
                          ) : (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation()
                                onAction("suspend", a.pid)
                              }}
                              className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-border bg-background/60 px-2 py-1 text-[11px] font-medium text-foreground transition-colors hover:bg-muted"
                            >
                              <PauseCircle className="size-3" aria-hidden />
                              {t("act.suspend")}
                            </button>
                          )}
                          <button
                            type="button"
                            onClick={(e) => {
                              e.stopPropagation()
                              onAction("kill", a.pid)
                            }}
                            className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-destructive/40 bg-destructive/15 px-2 py-1 text-[11px] font-medium text-destructive transition-colors hover:bg-destructive/25"
                          >
                            <Skull className="size-3" aria-hidden />
                            {t("act.kill")}
                          </button>
                        </div>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table>
        </div>
      )}

      {detail && (
        <AlertDetailModal
          alert={detail}
          alive={isAlive(detail.pid)}
          onClose={() => setDetail(null)}
        />
      )}

      <ConfirmDialog
        open={clearOpen}
        title={t("alerts.clear")}
        text={t("alerts.clearConfirm")}
        confirmLabel={t("alerts.clear")}
        danger
        onConfirm={async () => {
          setClearOpen(false)
          if (onClear) setClearMsg(await onClear())
        }}
        onCancel={() => setClearOpen(false)}
      />
    </section>
  )
}
