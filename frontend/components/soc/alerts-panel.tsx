"use client"

import { ScrollText, ShieldCheck, PauseCircle, Skull } from "lucide-react"
import { cn } from "@/lib/utils"
import { normalizeSeverity, severityColor, type Alert } from "@/lib/api"

export function SevBadge({ severity }: { severity: string }) {
  const sev = normalizeSeverity(severity)
  const color = severityColor[sev]
  return (
    <span
      className="rounded-full px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide"
      style={{ backgroundColor: `color-mix(in oklab, ${color} 16%, transparent)`, color }}
    >
      {sev}
    </span>
  )
}

export function AlertsPanel({
  alerts,
  selectedPid,
  onSelect,
  onAction,
  search,
}: {
  alerts: Alert[]
  selectedPid: number | null
  onSelect: (pid: number) => void
  onAction: (action: "kill" | "suspend", pid: number) => void
  search: string
}) {
  const term = search.trim().toLowerCase()
  const visible = term
    ? alerts.filter((a) =>
        `${a.process} ${a.pid} ${a.user} ${a.reason} ${a.source} ${a.severity}`
          .toLowerCase()
          .includes(term),
      )
    : alerts

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-3 flex items-center gap-2">
        <ScrollText className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">Rules Engine — Anomali Tespiti</h2>
        <span className="ml-auto font-mono text-[11px] text-muted-foreground">
          {visible.length} kayıt
        </span>
      </div>

      {visible.length === 0 ? (
        <div className="flex flex-1 flex-col items-center justify-center gap-2 py-10 text-muted-foreground">
          <ShieldCheck className="size-8" aria-hidden />
          <p className="text-sm">{term ? "Aramayla eşleşen anomali yok." : "Anomali tespit edilmedi."}</p>
        </div>
      ) : (
        <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin">
          <table className="w-full border-collapse text-left text-xs">
            <thead className="sticky top-0 bg-card">
              <tr className="border-b border-border text-muted-foreground">
                <th className="px-2.5 py-2 font-medium">Önem</th>
                <th className="px-2.5 py-2 font-medium">Process</th>
                <th className="px-2.5 py-2 font-medium">PID</th>
                <th className="px-2.5 py-2 font-medium">Kullanıcı</th>
                <th className="px-2.5 py-2 font-medium">Sebep</th>
                <th className="px-2.5 py-2 font-medium">Aksiyon</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((a, i) => (
                <tr
                  key={`${a.pid}-${a.source}-${i}`}
                  onClick={() => onSelect(a.pid)}
                  className={cn(
                    "cursor-pointer border-b border-border/60 transition-colors hover:bg-muted/40",
                    normalizeSeverity(a.severity) === "critical" && "bg-destructive/10",
                    selectedPid === a.pid && "bg-sidebar-accent",
                  )}
                >
                  <td className="px-2.5 py-2">
                    <SevBadge severity={a.severity} />
                  </td>
                  <td className="px-2.5 py-2 font-mono font-semibold text-foreground">{a.process}</td>
                  <td className="px-2.5 py-2 font-mono text-muted-foreground">{a.pid}</td>
                  <td className="px-2.5 py-2 font-mono" style={{ color: "var(--blueberry-skin)" }}>
                    {a.user}
                  </td>
                  <td className="px-2.5 py-2 text-foreground/90">
                    {a.reason}{" "}
                    <span className="text-[10px] uppercase text-muted-foreground">[{a.source}]</span>
                  </td>
                  <td className="px-2.5 py-2">
                    <div className="flex gap-1.5">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation()
                          onAction("suspend", a.pid)
                        }}
                        className="inline-flex items-center gap-1 rounded-md border border-border bg-background/60 px-2 py-1 text-[11px] font-medium text-foreground transition-colors hover:bg-muted"
                      >
                        <PauseCircle className="size-3" aria-hidden />
                        SUSPEND
                      </button>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation()
                          onAction("kill", a.pid)
                        }}
                        className="inline-flex items-center gap-1 rounded-md border border-destructive/40 bg-destructive/15 px-2 py-1 text-[11px] font-medium text-destructive transition-colors hover:bg-destructive/25"
                      >
                        <Skull className="size-3" aria-hidden />
                        KILL
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  )
}
