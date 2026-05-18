"use client"

// Onay diyaloğu: tarayıcının window.confirm'i yerine tasarımla uyumlu
// modal. Geri alınamaz aksiyonlarda (SONLANDIR, yeniden öğren…) kullanılır.
// Escape ve arka plana tıklama vazgeç sayılır.

import { useEffect } from "react"
import { TriangleAlert } from "lucide-react"
import { cn } from "@/lib/utils"
import { useI18n } from "@/lib/i18n"

export function ConfirmDialog({
  open,
  title,
  text,
  confirmLabel,
  danger = false,
  onConfirm,
  onCancel,
}: {
  open: boolean
  title: string
  text: string
  confirmLabel: string
  danger?: boolean
  onConfirm: () => void
  onCancel: () => void
}) {
  const { t } = useI18n()

  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCancel()
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [open, onCancel])

  if (!open) return null

  return (
    <div
      role="dialog"
      aria-modal="true"
      aria-label={title}
      onClick={onCancel}
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-sm"
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="w-full max-w-md rounded-2xl border border-border bg-card p-5 shadow-xl"
      >
        <div className="mb-2 flex items-center gap-2">
          <TriangleAlert
            className={cn("size-4", danger ? "text-destructive" : "text-primary")}
            aria-hidden
          />
          <h3 className="text-sm font-semibold text-foreground">{title}</h3>
        </div>
        <p className="mb-4 text-xs leading-relaxed text-muted-foreground">{text}</p>
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onCancel}
            autoFocus
            className="rounded-md border border-border px-3 py-1.5 text-xs font-medium text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            {t("common.cancel")}
          </button>
          <button
            type="button"
            onClick={onConfirm}
            className={cn(
              "rounded-md border px-3 py-1.5 text-xs font-semibold transition-colors",
              danger
                ? "border-destructive/50 bg-destructive/15 text-destructive hover:bg-destructive/25"
                : "border-primary/50 bg-primary/15 text-primary hover:bg-primary/25",
            )}
          >
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  )
}
