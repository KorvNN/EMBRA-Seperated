"use client"

// Aktif bağlantı tablosu: bağlantılar süreç (pid+comm) altında gruplanır —
// DNS çözen gibi çok-hedefli süreçler tek satıra iner, ok ile açılır.
// Her bağlantının ilk/son görülme zamanı gösterilir.

import { useState } from "react"
import { Waves, ShieldX, ShieldAlert, ShieldCheck, ChevronRight } from "lucide-react"
import { cn } from "@/lib/utils"
import type { Connection, ThreatStatus } from "@/lib/api"
import { useI18n } from "@/lib/i18n"

function StatusCell({ status }: { status: ThreatStatus }) {
  const { t } = useI18n()
  if (status === "malicious")
    return (
      <span className="inline-flex items-center gap-1 font-semibold text-destructive">
        <ShieldX className="size-3.5" aria-hidden /> {t("net.cellMalicious")}
      </span>
    )
  if (status === "suspicious")
    return (
      <span className="inline-flex items-center gap-1" style={{ color: "var(--gold)" }}>
        <ShieldAlert className="size-3.5" aria-hidden /> {t("net.cellSuspicious")}
      </span>
    )
  return (
    <span className="inline-flex items-center gap-1" style={{ color: "var(--blueberry-skin)" }}>
      <ShieldCheck className="size-3.5" aria-hidden /> {t("net.cellClean")}
    </span>
  )
}

// Grubun en kötü tehdit durumu: malicious > suspicious > clean.
const statusRank: Record<ThreatStatus, number> = { malicious: 2, suspicious: 1, clean: 0 }

// RFC3339 → yerel HH:MM:SS; eski backend'de alan yoksa "—".
function fmtTime(s: string | undefined): string {
  if (!s) return "—"
  const d = new Date(s)
  if (isNaN(d.getTime()) || d.getFullYear() < 2000) return "—"
  return d.toLocaleTimeString("tr-TR", { hour12: false })
}

type Group = {
  key: string
  pid: number
  comm: string
  conns: Connection[]
  total: number
  worst: ThreatStatus
  firstSeen: string
  lastSeen: string
}

function groupConnections(conns: Connection[]): Group[] {
  const byProc = new Map<string, Group>()
  for (const c of conns) {
    const key = `${c.pid}|${c.comm}`
    let g = byProc.get(key)
    if (!g) {
      g = {
        key,
        pid: c.pid,
        comm: c.comm,
        conns: [],
        total: 0,
        worst: "clean",
        firstSeen: c.first_seen,
        lastSeen: c.last_seen,
      }
      byProc.set(key, g)
    }
    g.conns.push(c)
    g.total += c.count
    if (statusRank[c.threat_status] > statusRank[g.worst]) g.worst = c.threat_status
    if (c.first_seen && (!g.firstSeen || c.first_seen < g.firstSeen)) g.firstSeen = c.first_seen
    if (c.last_seen && (!g.lastSeen || c.last_seen > g.lastSeen)) g.lastSeen = c.last_seen
  }
  const groups = [...byProc.values()]
  for (const g of groups)
    g.conns.sort(
      (a, b) => statusRank[b.threat_status] - statusRank[a.threat_status] || b.count - a.count,
    )
  groups.sort((a, b) => statusRank[b.worst] - statusRank[a.worst] || b.total - a.total)
  return groups
}

export function NetworkTable({
  connections,
  search,
}: {
  connections: Connection[]
  search: string
}) {
  const { t } = useI18n()
  const [open, setOpen] = useState<Set<string>>(new Set())

  const term = search.trim().toLowerCase()
  const visible = term
    ? connections.filter((c) =>
        `${c.comm} ${c.pid} ${c.dst_ip} ${c.dst_port} ${c.threat_status}`
          .toLowerCase()
          .includes(term),
      )
    : connections
  const groups = groupConnections(visible)

  const toggle = (key: string) =>
    setOpen((prev) => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      return next
    })

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-3 flex items-center gap-2">
        <Waves className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">
          {t("net.tableTitle")}
        </h2>
        <span className="ml-auto font-mono text-[11px] text-muted-foreground">
          {groups.length} {t("net.procCount")} · {visible.length} {t("net.connCount")}
        </span>
      </div>

      {visible.length === 0 ? (
        <p className="py-6 text-center text-sm text-muted-foreground">
          {term ? t("net.noMatch") : t("net.none")}
        </p>
      ) : (
        <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="sticky top-0 bg-card">
              <tr className="border-b border-border text-muted-foreground">
                <th className="px-2.5 py-2 font-medium">{t("common.process")}</th>
                <th className="px-2.5 py-2 font-medium">PID</th>
                <th className="px-2.5 py-2 font-medium">{t("net.dstIp")}</th>
                <th className="px-2.5 py-2 font-medium">Port</th>
                <th className="px-2.5 py-2 font-medium">{t("common.status")}</th>
                <th className="px-2.5 py-2 font-medium">{t("net.count")}</th>
                <th className="px-2.5 py-2 font-medium">{t("net.firstSeen")}</th>
                <th className="px-2.5 py-2 font-medium">{t("net.lastSeen")}</th>
              </tr>
            </thead>
            <tbody>
              {groups.map((g) => {
                const isOpen = open.has(g.key)
                return [
                  <tr
                    key={g.key}
                    onClick={() => toggle(g.key)}
                    className={cn(
                      "cursor-pointer border-b border-border/60 transition-colors hover:bg-muted/30",
                      g.worst === "malicious" && "bg-destructive/10",
                    )}
                  >
                    <td className="px-2.5 py-2 font-mono font-semibold text-foreground">
                      <span className="inline-flex items-center gap-1.5">
                        <ChevronRight
                          className={cn(
                            "size-3.5 shrink-0 text-muted-foreground transition-transform",
                            isOpen && "rotate-90",
                          )}
                          aria-hidden
                        />
                        {g.comm}
                      </span>
                    </td>
                    <td className="px-2.5 py-2 font-mono text-muted-foreground">{g.pid}</td>
                    <td className="px-2.5 py-2 text-muted-foreground">
                      {g.conns.length === 1 ? (
                        <code className="rounded bg-background/60 px-1.5 py-0.5 font-mono text-foreground">
                          {g.conns[0].dst_ip}
                        </code>
                      ) : (
                        `${g.conns.length} ${t("net.targets")}`
                      )}
                    </td>
                    <td className="px-2.5 py-2 font-mono text-foreground/90">
                      {g.conns.length === 1 ? g.conns[0].dst_port : ""}
                    </td>
                    <td className="px-2.5 py-2">
                      <StatusCell status={g.worst} />
                    </td>
                    <td className="px-2.5 py-2 font-mono text-foreground/90">{g.total}</td>
                    <td className="px-2.5 py-2 font-mono text-muted-foreground">
                      {fmtTime(g.firstSeen)}
                    </td>
                    <td className="px-2.5 py-2 font-mono text-muted-foreground">
                      {fmtTime(g.lastSeen)}
                    </td>
                  </tr>,
                  ...(isOpen && g.conns.length > 1
                    ? g.conns.map((c) => (
                        <tr
                          key={`${g.key}-${c.dst_ip}-${c.dst_port}`}
                          className={cn(
                            "border-b border-border/40 bg-background/30",
                            c.threat_status === "malicious" && "bg-destructive/10",
                          )}
                        >
                          <td className="px-2.5 py-1.5" />
                          <td className="px-2.5 py-1.5" />
                          <td className="px-2.5 py-1.5">
                            <code className="rounded bg-background/60 px-1.5 py-0.5 font-mono text-foreground">
                              {c.dst_ip}
                            </code>
                          </td>
                          <td className="px-2.5 py-1.5 font-mono text-foreground/90">
                            {c.dst_port}
                          </td>
                          <td className="px-2.5 py-1.5">
                            <StatusCell status={c.threat_status} />
                          </td>
                          <td className="px-2.5 py-1.5 font-mono text-foreground/90">{c.count}</td>
                          <td className="px-2.5 py-1.5 font-mono text-muted-foreground">
                            {fmtTime(c.first_seen)}
                          </td>
                          <td className="px-2.5 py-1.5 font-mono text-muted-foreground">
                            {fmtTime(c.last_seen)}
                          </td>
                        </tr>
                      ))
                    : []),
                ]
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
