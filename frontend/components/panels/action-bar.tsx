"use client"

import { cn } from "@/lib/utils"
import { useI18n } from "@/lib/i18n"
import type { ProcessNode } from "@/lib/api"

export function ActionBar({
  pid,
  node,
  hasToken,
  onAction,
  message,
}: {
  pid: number | null
  node: ProcessNode | null
  hasToken: boolean
  onAction: (action: "kill" | "suspend" | "resume", pid: number) => void
  message: { ok: boolean; text: string } | null
}) {
  const { t } = useI18n()
  return (
    <footer className="flex flex-wrap items-center gap-3 border-t border-border bg-card/60 px-4 py-3 backdrop-blur lg:px-6">
      <div className="min-w-0 text-xs text-muted-foreground">
        {pid != null ? (
          <span className="truncate">
            {t("bar.selected")}{" "}
            <span className="font-mono font-medium text-foreground">
              {node ? node.name : "?"} (PID {pid})
            </span>
            {!hasToken && (
              <span className="ml-2 text-[11px]" style={{ color: "var(--gold)" }}>
                {t("bar.needToken")}
              </span>
            )}
          </span>
        ) : (
          <span>{t("bar.pick")}</span>
        )}
      </div>

      {message && (
        <p
          className={cn("min-w-0 truncate text-xs", message.ok ? "" : "text-destructive")}
          style={message.ok ? { color: "var(--blueberry-skin)" } : undefined}
          title={message.text}
        >
          {message.ok ? "✓ " : "✗ "}
          {message.text}
        </p>
      )}

      <div className="ml-auto flex items-center gap-2">
        <button
          type="button"
          disabled={pid == null}
          onClick={() => pid != null && onAction("resume", pid)}
          className="rounded-lg border border-border bg-background/60 px-4 py-2.5 text-sm font-medium text-foreground transition-colors hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50"
        >
          {t("bar.resumeLong")}
        </button>
        <button
          type="button"
          disabled={pid == null}
          onClick={() => pid != null && onAction("suspend", pid)}
          className="rounded-lg border border-border bg-background/60 px-4 py-2.5 text-sm font-medium text-foreground transition-colors hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50"
        >
          {t("bar.suspendLong")}
        </button>
        <button
          type="button"
          disabled={pid == null}
          onClick={() => pid != null && onAction("kill", pid)}
          className={cn(
            "rounded-lg px-5 py-2.5 text-sm font-semibold transition-all",
            "border border-destructive/40 bg-destructive/15 text-destructive",
            "hover:bg-destructive/25 disabled:cursor-not-allowed disabled:opacity-50",
          )}
        >
          {t("bar.killLong")}
        </button>
      </div>
    </footer>
  )
}
