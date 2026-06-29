"use client"

// Genel Bakış paneli: en çok syscall yapan canlı süreçler. Kernel Event
// Akışı "ne oluyor"u gösterirken bu panel "kaynağı kim yakıyor"u gösterir.
// Bir satıra tıklamak süreç detay popup'ını açar.

import { Flame, HelpCircle } from "lucide-react"
import { flattenTree, totalSyscalls, type ProcessNode } from "@/lib/api"
import { useI18n } from "@/lib/i18n"

export function TopProcesses({
  roots,
  onInspect,
}: {
  roots: ProcessNode[]
  onInspect: (pid: number) => void
}) {
  const { t } = useI18n()
  const nodes = [...flattenTree(roots).values()]
    .map((n) => ({ n, total: totalSyscalls(n) }))
    .filter((x) => x.total > 0)
    .sort((a, b) => b.total - a.total)
    .slice(0, 10)

  const max = nodes[0]?.total ?? 1

  return (
    <section className="flex h-full min-h-0 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-3 flex items-center gap-2">
        <Flame className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">{t("top.title")}</h2>
        <span className="group relative ml-auto flex cursor-help items-center text-muted-foreground transition-colors hover:text-foreground">
          <HelpCircle className="size-4" aria-label={t("top.unit")} />
          {/* Anında açılan stilli popup — native title gecikmeli ve sönüktü */}
          <span
            role="tooltip"
            className="pointer-events-none absolute right-0 top-full z-20 mt-1.5 hidden w-64 rounded-lg border border-border bg-popover p-2.5 text-[11px] font-normal leading-relaxed text-popover-foreground shadow-lg group-hover:block"
          >
            {t("top.unitTip")}
          </span>
        </span>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin">
        {nodes.length === 0 ? (
          <p className="py-4 text-center text-xs text-muted-foreground">
            {t("top.empty")}
          </p>
        ) : (
          <ul className="space-y-1.5">
            {nodes.map(({ n, total }) => {
              const pct = Math.max(4, (total / max) * 100)
              return (
                <li key={n.pid}>
                  <button
                    type="button"
                    onClick={() => onInspect(n.pid)}
                    className="group w-full rounded-md px-2 py-1.5 text-left transition-colors hover:bg-muted/40"
                    title={t("feed.openDetail")}
                  >
                    <div className="flex items-center gap-2 text-xs">
                      <span className="min-w-0 flex-1 truncate font-mono font-medium text-foreground">
                        {n.name}
                        <span className="ml-1.5 text-muted-foreground">[{n.pid}]</span>
                      </span>
                      <span style={{ color: "var(--blueberry-skin)" }} className="shrink-0 truncate font-mono text-[11px]">
                        {n.user}
                      </span>
                      <span className="shrink-0 font-mono text-[11px] font-semibold text-foreground">
                        {total.toLocaleString("tr-TR")}
                      </span>
                    </div>
                    {/* Görece etkinlik çubuğu */}
                    <div className="mt-1 h-1 w-full overflow-hidden rounded-full bg-secondary">
                      <div
                        className="h-full rounded-full transition-[width] duration-500"
                        style={{ width: `${pct}%`, backgroundColor: "var(--primary)" }}
                      />
                    </div>
                  </button>
                </li>
              )
            })}
          </ul>
        )}
      </div>
    </section>
  )
}
