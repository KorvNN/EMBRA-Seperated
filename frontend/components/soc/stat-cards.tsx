"use client"

import { Cpu, Skull, ScrollText, Globe, ShieldCheck } from "lucide-react"
import { maxSeverity, severityColor, type Alert } from "@/lib/api"

function Card({
  icon: Icon,
  label,
  value,
  sub,
  color,
}: {
  icon: typeof Cpu
  label: string
  value: string | number
  sub?: string
  color: string
}) {
  return (
    <div className="glass min-w-0 rounded-2xl border border-border p-4">
      <div className="flex items-center justify-between">
        <span
          className="grid size-10 place-items-center rounded-xl"
          style={{ backgroundColor: `color-mix(in oklab, ${color} 16%, transparent)`, color }}
        >
          <Icon className="size-5" aria-hidden />
        </span>
        <span className="font-mono text-2xl font-bold" style={{ color }}>
          {value}
        </span>
      </div>
      <p className="mt-3 text-sm font-medium text-foreground">{label}</p>
      <p className="text-[11px] text-muted-foreground">{sub ?? " "}</p>
    </div>
  )
}

export function StatCards({
  processCount,
  zombieCount,
  alerts,
  maliciousCount,
  connectionCount,
  hardeningIssues,
}: {
  processCount: number
  zombieCount: number
  alerts: Alert[]
  maliciousCount: number
  connectionCount: number
  hardeningIssues: number
}) {
  const worst = maxSeverity(alerts)
  const ok = "var(--blueberry-skin)"

  return (
    <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
      <Card
        icon={Cpu}
        label="Canlı Süreç"
        value={processCount}
        sub="eBPF + /proc birleşimi"
        color={ok}
      />
      <Card
        icon={zombieCount > 0 ? Skull : ScrollText}
        label="Anomali"
        value={alerts.length}
        sub={
          zombieCount > 0
            ? `${zombieCount} zombi süreç`
            : worst
              ? `en yüksek önem: ${worst}`
              : "rules engine sessiz"
        }
        color={alerts.length ? severityColor[worst ?? "low"] : ok}
      />
      <Card
        icon={Globe}
        label="Zararlı Bağlantı"
        value={maliciousCount}
        sub={`${connectionCount} aktif bağlantı izleniyor`}
        color={maliciousCount ? "var(--danger)" : ok}
      />
      <Card
        icon={ShieldCheck}
        label="Hardening Bulgusu"
        value={hardeningIssues}
        sub="SUID · SSH · açık port"
        color={hardeningIssues ? "var(--gold)" : ok}
      />
    </div>
  )
}
