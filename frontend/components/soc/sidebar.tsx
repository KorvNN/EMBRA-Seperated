"use client"

import { LayoutDashboard, ScrollText, GitBranch, ShieldCheck, ShieldHalf, Waves } from "lucide-react"
import { cn } from "@/lib/utils"

export type NavId = "dashboard" | "alerts" | "tree" | "network" | "hardening"

const nav: { id: NavId; label: string; icon: typeof LayoutDashboard }[] = [
  { id: "dashboard", label: "Genel Bakış", icon: LayoutDashboard },
  { id: "alerts", label: "Anomaliler", icon: ScrollText },
  { id: "tree", label: "Process Tree", icon: GitBranch },
  { id: "network", label: "Network & Threat", icon: Waves },
  { id: "hardening", label: "Hardening", icon: ShieldCheck },
]

export function Sidebar({
  active,
  onSelect,
  badges = {},
}: {
  active: NavId
  onSelect: (id: NavId) => void
  badges?: Partial<Record<NavId, number>>
}) {
  return (
    <aside className="flex h-full w-16 shrink-0 flex-col items-center gap-2 border-r border-sidebar-border bg-sidebar py-4 lg:w-60 lg:items-stretch lg:px-3">
      <div className="mb-4 flex items-center gap-3 px-1 lg:px-2">
        <div className="grid size-9 shrink-0 place-items-center rounded-xl bg-[var(--sidebar-primary)] text-[var(--sidebar-primary-foreground)] shadow-[0_0_20px_rgba(255,174,52,0.35)]">
          <ShieldHalf className="size-5" aria-hidden />
        </div>
        <div className="hidden lg:block">
          <p className="text-sm font-semibold leading-tight text-sidebar-foreground">SysWard</p>
          <p className="text-[11px] leading-tight text-[#8fa3cf]">SOC Console</p>
        </div>
      </div>

      <nav className="flex flex-1 flex-col gap-1" aria-label="Primary">
        {nav.map((item) => {
          const Icon = item.icon
          const isActive = item.id === active
          const badge = badges[item.id] ?? 0
          return (
            <button
              key={item.id}
              type="button"
              onClick={() => onSelect(item.id)}
              aria-current={isActive ? "page" : undefined}
              title={item.label}
              className={cn(
                "group relative flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm transition-colors",
                "justify-center lg:justify-start",
                isActive
                  ? "bg-sidebar-accent text-sidebar-accent-foreground"
                  : "text-[#8fa3cf] hover:bg-sidebar-accent/60 hover:text-sidebar-foreground",
              )}
            >
              <Icon
                className={cn(
                  "size-5 shrink-0 transition-colors",
                  isActive ? "text-[var(--sidebar-primary)]" : "text-current",
                )}
                aria-hidden
              />
              <span className="hidden truncate lg:inline">{item.label}</span>
              {badge > 0 && (
                <span className="absolute right-1 top-1 grid min-w-4 place-items-center rounded-full bg-destructive px-1 font-mono text-[10px] font-semibold leading-4 text-destructive-foreground lg:static lg:ml-auto">
                  {badge}
                </span>
              )}
              {isActive && badge === 0 && (
                <span
                  className="ml-auto hidden size-1.5 rounded-full bg-[var(--sidebar-primary)] lg:block"
                  aria-hidden
                />
              )}
            </button>
          )
        })}
      </nav>
    </aside>
  )
}
