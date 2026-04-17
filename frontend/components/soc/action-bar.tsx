"use client"

import { ShieldCheck, PauseCircle, Skull, KeyRound } from "lucide-react"
import { cn } from "@/lib/utils"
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
  onAction: (action: "kill" | "suspend", pid: number) => void
  message: { ok: boolean; text: string } | null
}) {
  return (
    <footer className="flex flex-wrap items-center gap-3 border-t border-border bg-card/60 px-4 py-3 backdrop-blur lg:px-6">
      <div className="flex min-w-0 items-center gap-2 text-xs text-muted-foreground">
        <ShieldCheck className="size-4 shrink-0 text-primary" aria-hidden />
        {pid != null ? (
          <span className="truncate">
            Seçili süreç:{" "}
            <span className="font-mono font-medium text-foreground">
              {node ? node.name : "?"} (PID {pid})
            </span>
            {!hasToken && (
              <span className="ml-2 inline-flex items-center gap-1 text-[11px]" style={{ color: "var(--gold)" }}>
                <KeyRound className="size-3" aria-hidden />
                aksiyon için üst çubuğa token girin
              </span>
            )}
          </span>
        ) : (
          <span>Aksiyon (kısıtla) için listeden bir süreç seçin.</span>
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
          onClick={() => pid != null && onAction("suspend", pid)}
          className="inline-flex items-center gap-2 rounded-lg border border-border bg-background/60 px-4 py-2.5 text-sm font-medium text-foreground transition-colors hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50"
        >
          <PauseCircle className="size-4 text-primary" aria-hidden />
          Suspend (SIGSTOP)
        </button>
        <button
          type="button"
          disabled={pid == null}
          onClick={() => pid != null && onAction("kill", pid)}
          className={cn(
            "inline-flex items-center gap-2 rounded-lg px-5 py-2.5 text-sm font-semibold transition-all",
            "border border-destructive/40 bg-destructive/15 text-destructive",
            "hover:bg-destructive/25 disabled:cursor-not-allowed disabled:opacity-50",
          )}
        >
          <Skull className="size-4" aria-hidden />
          Kill (SIGKILL)
        </button>
      </div>
    </footer>
  )
}
