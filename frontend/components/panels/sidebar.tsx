"use client"

import { Settings } from "lucide-react"
import { cn } from "@/lib/utils"
import { useI18n, type TKey } from "@/lib/i18n"

export type NavId =
  | "dashboard"
  | "alerts"
  | "baseline"
  | "novelty"
  | "tree"
  | "network"
  | "intel"
  | "hardening"
  | "settings"

// Ayarlar en altta ayrı durur; diğerleri operasyon görünümleridir.
const mainNav: NavId[] = [
  "dashboard",
  "alerts",
  "baseline",
  "novelty",
  "tree",
  "network",
  "intel",
  "hardening",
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
  const { t } = useI18n()

  const item = (id: NavId, bottom = false) => {
    const isActive = id === active
    const badge = badges[id] ?? 0
    const label = t(`nav.${id}` as TKey)
    return (
      <button
        key={id}
        type="button"
        onClick={() => onSelect(id)}
        aria-current={isActive ? "page" : undefined}
        title={label}
        className={cn(
          "group relative flex items-center gap-3 rounded-lg px-3 py-2.5 text-sm transition-colors",
          "justify-center lg:justify-start",
          isActive
            ? "bg-sidebar-accent font-medium text-sidebar-accent-foreground"
            : "text-[#8fa3cf] hover:bg-sidebar-accent/60 hover:text-sidebar-foreground",
        )}
      >
        {bottom ? (
          <Settings className={cn("size-4 shrink-0", isActive && "text-[var(--sidebar-primary)]")} aria-hidden />
        ) : (
          <span
            className={cn("font-semibold lg:hidden", isActive && "text-[var(--sidebar-primary)]")}
            aria-hidden
          >
            {label[0]}
          </span>
        )}
        <span className={cn("hidden truncate lg:inline")}>{label}</span>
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
  }

  return (
    <aside className="flex h-full w-16 shrink-0 flex-col items-center gap-2 border-r border-sidebar-border bg-sidebar py-4 lg:w-60 lg:items-stretch lg:px-3">
      <div className="mb-6 flex flex-col px-1 pt-1 lg:px-3">
        <p className="select-none text-center text-2xl font-bold leading-none tracking-[0.3em] text-sidebar-foreground lg:text-left">
          <span className="lg:hidden">
            E<span className="text-[var(--sidebar-primary)]">.</span>
          </span>
          <span className="hidden lg:inline">
            EMBRA<span className="text-[var(--sidebar-primary)]">.</span>
          </span>
        </p>
        <p className="mt-1.5 hidden select-none text-[10px] font-medium uppercase tracking-[0.18em] text-sidebar-foreground/50 lg:block">
          Embrace The System
        </p>
      </div>

      <nav className="flex flex-1 flex-col gap-1" aria-label="Primary">
        {mainNav.map((id) => item(id))}
        {/* Ayarlar en altta ayrı durur; ayırıcı çizgi butonun HOVER alanına
            karışmasın diye ayrı bir öğe — buton diğerleriyle birebir aynı. */}
        <div className="mt-auto mb-1 border-t border-sidebar-border" aria-hidden />
        {item("settings", true)}
      </nav>
    </aside>
  )
}
