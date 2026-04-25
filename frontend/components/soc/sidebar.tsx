"use client"

import { cn } from "@/lib/utils"

export type NavId = "dashboard" | "alerts" | "tree" | "network" | "hardening"

const nav: { id: NavId; label: string }[] = [
  { id: "dashboard", label: "Genel Bakış" },
  { id: "alerts", label: "Anomaliler" },
  { id: "tree", label: "Process Tree" },
  { id: "network", label: "Network & Threat" },
  { id: "hardening", label: "Hardening" },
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
      <div className="mb-6 flex justify-center px-1 pt-1 lg:justify-start lg:px-3">
        <p className="select-none text-lg font-bold leading-none tracking-[0.3em] text-sidebar-foreground">
          <span className="lg:hidden">
            E<span className="text-[var(--sidebar-primary)]">.</span>
          </span>
          <span className="hidden lg:inline">
            EMBRA<span className="text-[var(--sidebar-primary)]">.</span>
          </span>
        </p>
      </div>

      <nav className="flex flex-1 flex-col gap-1" aria-label="Primary">
        {nav.map((item) => {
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
                  ? "bg-sidebar-accent font-medium text-sidebar-accent-foreground"
                  : "text-[#8fa3cf] hover:bg-sidebar-accent/60 hover:text-sidebar-foreground",
              )}
            >
              <span
                className={cn(
                  "font-semibold lg:hidden",
                  isActive && "text-[var(--sidebar-primary)]",
                )}
                aria-hidden
              >
                {item.label[0]}
              </span>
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
