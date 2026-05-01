"use client"

// Ayarlar: arayüz tercihleri (dil, yenileme aralığı, anomali filtreleri).
// Tümü client-side (localStorage) — backend'e hiçbir şey yazmaz.

import { Settings, RotateCcw } from "lucide-react"
import { cn } from "@/lib/utils"
import { useI18n, type Lang, type TKey } from "@/lib/i18n"
import type { Severity } from "@/lib/api"

function Row({
  label,
  desc,
  children,
}: {
  label: string
  desc: string
  children: React.ReactNode
}) {
  return (
    <div className="flex flex-col gap-2 border-b border-border/60 py-4 last:border-0 sm:flex-row sm:items-center sm:gap-6">
      <div className="min-w-0 sm:w-1/2">
        <p className="text-sm font-medium text-foreground">{label}</p>
        <p className="mt-0.5 text-xs leading-relaxed text-muted-foreground">{desc}</p>
      </div>
      <div className="flex flex-wrap items-center gap-1.5 sm:ml-auto">{children}</div>
    </div>
  )
}

function Chip({
  active,
  onClick,
  children,
}: {
  active: boolean
  onClick: () => void
  children: React.ReactNode
}) {
  return (
    <button
      type="button"
      onClick={onClick}
      className={cn(
        "rounded-md border px-3 py-1.5 text-xs font-medium transition-colors",
        active
          ? "border-primary/50 bg-primary/15 text-primary"
          : "border-border text-muted-foreground hover:bg-muted/40",
      )}
    >
      {children}
    </button>
  )
}

const langs: { id: Lang; label: string }[] = [
  { id: "tr", label: "Türkçe" },
  { id: "en", label: "English" },
]

const polls = [2000, 5000, 10000]

const sevOptions: { id: Severity; key: TKey }[] = [
  { id: "low", key: "set.minSevAll" },
  { id: "medium", key: "set.minSevMed" },
  { id: "high", key: "set.minSevHigh" },
]

export function SettingsPanel() {
  const { t, prefs, setPref, resetPrefs } = useI18n()

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-1 flex items-center gap-2">
        <Settings className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">{t("set.title")}</h2>
        <button
          type="button"
          onClick={resetPrefs}
          className="ml-auto inline-flex items-center gap-1.5 rounded-md border border-border px-2.5 py-1 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
        >
          <RotateCcw className="size-3" aria-hidden />
          {t("set.reset")}
        </button>
      </div>
      <p className="mb-2 text-[11px] text-muted-foreground">{t("set.desc")}</p>

      <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin">
        <Row label={t("set.lang")} desc={t("set.langDesc")}>
          {langs.map((l) => (
            <Chip key={l.id} active={prefs.lang === l.id} onClick={() => setPref("lang", l.id)}>
              {l.label}
            </Chip>
          ))}
        </Row>

        <Row label={t("set.poll")} desc={t("set.pollDesc")}>
          {polls.map((ms) => (
            <Chip key={ms} active={prefs.pollMs === ms} onClick={() => setPref("pollMs", ms)}>
              {ms / 1000}s
            </Chip>
          ))}
        </Row>

        <Row label={t("set.baseline")} desc={t("set.baselineDesc")}>
          <Chip active={prefs.showBaseline} onClick={() => setPref("showBaseline", true)}>
            {t("set.on")}
          </Chip>
          <Chip active={!prefs.showBaseline} onClick={() => setPref("showBaseline", false)}>
            {t("set.off")}
          </Chip>
        </Row>

        <Row label={t("set.minSev")} desc={t("set.minSevDesc")}>
          {sevOptions.map((o) => (
            <Chip key={o.id} active={prefs.minSev === o.id} onClick={() => setPref("minSev", o.id)}>
              {t(o.key)}
            </Chip>
          ))}
        </Row>

        {/* Bilgi bölümü: sistem servisi tarayıcıdan yönetilemez (arayüz
            sisteme yazmaz) — hazır unit dosyası + kurulum komutları. */}
        <div className="py-4">
          <p className="text-sm font-medium text-foreground">{t("set.autostart")}</p>
          <p className="mt-0.5 max-w-prose text-xs leading-relaxed text-muted-foreground">
            {t("set.autostartDesc")}
          </p>
          <pre className="mt-2 overflow-x-auto rounded-lg border border-border bg-background/60 p-3 font-mono text-[11px] leading-relaxed text-foreground">
{`sudo cp packaging/embra.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now embra`}
          </pre>
        </div>
      </div>
    </section>
  )
}
