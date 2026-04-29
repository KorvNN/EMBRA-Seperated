"use client"

import { Waves, ShieldX, ShieldAlert, ShieldCheck } from "lucide-react"
import { cn } from "@/lib/utils"
import type { Connection } from "@/lib/api"
import { useI18n } from "@/lib/i18n"

function StatusCell({ status }: { status: Connection["threat_status"] }) {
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

export function NetworkTable({
  connections,
  search,
}: {
  connections: Connection[]
  search: string
}) {
  const { t } = useI18n()
  const term = search.trim().toLowerCase()
  const visible = (
    term
      ? connections.filter((c) =>
          `${c.comm} ${c.pid} ${c.dst_ip} ${c.dst_port} ${c.threat_status}`
            .toLowerCase()
            .includes(term),
        )
      : connections
  ).sort(
    (a, b) =>
      (b.threat_status === "malicious" ? 1 : 0) - (a.threat_status === "malicious" ? 1 : 0) ||
      b.count - a.count,
  )

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-3 flex items-center gap-2">
        <Waves className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">
          {t("net.tableTitle")}
        </h2>
        <span className="ml-auto font-mono text-[11px] text-muted-foreground">
          {visible.length} {t("net.connCount")}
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
              </tr>
            </thead>
            <tbody>
              {visible.map((c) => (
                <tr
                  key={`${c.pid}-${c.dst_ip}-${c.dst_port}`}
                  className={cn(
                    "border-b border-border/60",
                    c.threat_status === "malicious" && "bg-destructive/10",
                  )}
                >
                  <td className="px-2.5 py-2 font-mono font-semibold text-foreground">{c.comm}</td>
                  <td className="px-2.5 py-2 font-mono text-muted-foreground">{c.pid}</td>
                  <td className="px-2.5 py-2">
                    <code className="rounded bg-background/60 px-1.5 py-0.5 font-mono text-foreground">
                      {c.dst_ip}
                    </code>
                  </td>
                  <td className="px-2.5 py-2 font-mono text-foreground/90">{c.dst_port}</td>
                  <td className="px-2.5 py-2">
                    <StatusCell status={c.threat_status} />
                  </td>
                  <td className="px-2.5 py-2 font-mono text-foreground/90">{c.count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
