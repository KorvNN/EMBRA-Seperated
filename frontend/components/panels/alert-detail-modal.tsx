"use client"

// Alarm detay modal'ı: bir anomalinin tüm bilgisi — kaynak, tam zaman,
// tetikleyen syscall'lar ve kaynağa özgü alanlar (korelasyon zinciri,
// Sigma kural kimliği, çözümlenen IP'ler…). Süreç sonlanmış olsa da
// alarmın kendisi eksiksiz incelenebilir.

import { useEffect } from "react"
import { X, ScrollText } from "lucide-react"
import { type Alert } from "@/lib/api"
import { alertMessage, fmtTimestamp } from "@/lib/events"
import { useI18n, type TKey } from "@/lib/i18n"
import { SevBadge } from "@/components/panels/alerts-panel"

// Bilinen alan anahtarlarının okunur etiketleri; bilinmeyenler ham geçer.
const fieldLabels: Record<string, TKey> = {
  chain: "adet.chain",
  rule_id: "adet.ruleId",
  sigma_level: "adet.sigmaLevel",
  matched_type: "adet.matchedType",
  domain: "adet.domain",
  resolved_ips: "adet.resolvedIps",
  threat_note: "adet.threatNote",
  threat_status: "adet.threatStatus",
}

// Ayrı gösterilen / tekrar eden alanlar detay listesinde atlanır.
// technique başlıkta rozet olarak gösterilir.
const hiddenFields = new Set(["syscalls", "rule_source", "correlation", "suppressed", "technique"])

// mitreURL, "T1055.008" → attack.mitre.org tekniği/alt-tekniği bağlantısı.
function mitreURL(tech: string): string {
  const [base, sub] = tech.split(".")
  return `https://attack.mitre.org/techniques/${base}/${sub ? sub + "/" : ""}`
}

function Meta({
  label,
  value,
  className,
}: {
  label: string
  value: string
  className?: string
}) {
  return (
    <div className={`rounded-lg border border-border bg-background/50 px-3 py-2 ${className ?? ""}`}>
      <p className="text-[10px] uppercase tracking-wide text-muted-foreground">{label}</p>
      <p className="truncate font-mono text-xs text-foreground" title={value}>
        {value}
      </p>
    </div>
  )
}

export function AlertDetailModal({
  alert,
  alive,
  onClose,
}: {
  alert: Alert
  alive: boolean
  onClose: () => void
}) {
  const { t } = useI18n()

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => e.key === "Escape" && onClose()
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [onClose])

  const srcLabel = ["sigma", "lolbin", "profile", "baseline", "correlation"].includes(alert.source)
    ? t(`src.${alert.source}` as TKey)
    : alert.source.toUpperCase()

  const detailFields = Object.entries(alert.fields ?? {}).filter(
    ([k, v]) => !hiddenFields.has(k) && v !== "",
  )
  const technique = alert.fields?.technique ?? ""

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-sm"
      onClick={onClose}
      role="dialog"
      aria-modal="true"
      aria-label={t("adet.title")}
    >
      <div
        onClick={(e) => e.stopPropagation()}
        className="flex max-h-[85vh] w-full max-w-xl flex-col rounded-2xl border border-border bg-card shadow-xl"
      >
        <div className="flex items-center gap-2 border-b border-border px-5 py-3.5">
          <ScrollText className="size-4 text-primary" aria-hidden />
          <h3 className="text-sm font-semibold text-foreground">{t("adet.title")}</h3>
          <SevBadge severity={alert.severity} />
          <span className="text-[10px] font-semibold text-muted-foreground">[{srcLabel}]</span>
          {technique && (
            <a
              href={mitreURL(technique)}
              target="_blank"
              rel="noreferrer"
              title={t("adet.mitreHint")}
              className="rounded-md border border-amber-500/40 bg-amber-500/10 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-amber-600 transition-colors hover:bg-amber-500/20 dark:text-amber-400"
            >
              ATT&CK {technique}
            </a>
          )}
          <button
            type="button"
            onClick={onClose}
            aria-label={t("common.close")}
            className="ml-auto rounded-md p-1 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            <X className="size-4" aria-hidden />
          </button>
        </div>

        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5 scrollbar-thin">
          <p className="text-sm leading-relaxed text-foreground">{alertMessage(alert, t)}</p>

          {/* Zaman damgası (tarih+saat+ms) uzun: çift sütun kaplar. */}
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-5">
            <Meta label={t("common.process")} value={alert.process} />
            <Meta label="PID" value={String(alert.pid)} />
            <Meta label={t("common.user")} value={alert.user} />
            <Meta
              label={t("common.time")}
              value={alert.time ? fmtTimestamp(alert.time) : "—"}
              className="col-span-2"
            />
          </div>

          {!alive && (
            <p className="rounded-lg border border-border bg-background/60 p-2.5 text-[11px] leading-relaxed text-muted-foreground">
              {t("adet.ended")}
            </p>
          )}

          {alert.syscalls.length > 0 && (
            <div>
              <p className="mb-1.5 text-[11px] font-medium text-muted-foreground">
                {t("adet.syscalls")}
              </p>
              <div className="flex flex-wrap gap-1">
                {alert.syscalls.map((s) => (
                  <span
                    key={s}
                    className="rounded-md border border-border bg-background/60 px-1.5 py-0.5 font-mono text-[10px] text-foreground/90"
                  >
                    {s}
                  </span>
                ))}
              </div>
            </div>
          )}

          {detailFields.length > 0 && (
            <div>
              <p className="mb-1.5 text-[11px] font-medium text-muted-foreground">
                {t("adet.fields")}
              </p>
              <dl className="divide-y divide-border/60 rounded-lg border border-border bg-background/50">
                {detailFields.map(([k, v]) => (
                  <div key={k} className="flex items-start gap-3 px-3 py-2">
                    <dt className="w-32 shrink-0 text-[11px] text-muted-foreground">
                      {fieldLabels[k] ? t(fieldLabels[k]) : k}
                    </dt>
                    <dd className="break-all font-mono text-[11px] text-foreground/90">{v}</dd>
                  </div>
                ))}
              </dl>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
