"use client"

// Ayarlar: arayüz tercihleri (dil, yenileme aralığı, anomali filtreleri,
// açılış görünümü…) client-side (localStorage) tutulur. "Sunucu ayarları"
// bölümü tek istisnadır: davranış profili motoru aç/kapat backend'e gider
// ve tespit davranışını değiştirdiği için aksiyon token'ı ister.

import { useCallback, useEffect, useState } from "react"
import { Settings, RotateCcw, ServerCog } from "lucide-react"
import { cn } from "@/lib/utils"
import { useI18n, type Lang, type NavPref, type TKey } from "@/lib/i18n"
import {
  getBaseline,
  getRespond,
  setBaselineEnabled,
  setRespondEnabled,
  validToken,
  type Severity,
} from "@/lib/api"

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

// Açılışta otomatik başlatma: init sistemine göre kurulum komutları.
// Komutlar çevrilmez (kabuk komutu); dropdown etiketi init adının kendisidir.
const initSystems: { id: string; label: string; cmds: string }[] = [
  {
    id: "systemd",
    label: "systemd (Arch, Debian, Fedora…)",
    cmds: `sudo cp packaging/embra.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now embra
# log: journalctl -u embra -f`,
  },
  {
    id: "openrc",
    label: "OpenRC (Alpine, Gentoo, Artix)",
    cmds: `sudo cp packaging/embra.openrc /etc/init.d/embra
sudo chmod +x /etc/init.d/embra
sudo rc-update add embra default
sudo rc-service embra start
# log: /var/log/embra.log`,
  },
  {
    id: "runit",
    label: "runit (Void, Artix)",
    cmds: `sudo cp -r packaging/runit/embra /etc/sv/
sudo ln -s /etc/sv/embra /var/service/    # Void
# Artix: sudo ln -s /etc/sv/embra /run/runit/service/
sudo sv status embra`,
  },
  {
    id: "cron",
    label: "cron @reboot (evrensel)",
    cmds: `sudo crontab -e
# şu satırı ekle (yolları düzenle):
@reboot EMBRA_HOME=/home/kroven/EMBRA-Seperated /home/kroven/EMBRA-Seperated/bin/embra`,
  },
]

const polls = [2000, 5000, 10000]
const feedLimits = [120, 250, 500]
const navOptions: NavPref[] = [
  "dashboard",
  "alerts",
  "baseline",
  "novelty",
  "tree",
  "network",
  "intel",
  "hardening",
]

const sevOptions: { id: Severity; key: TKey }[] = [
  { id: "low", key: "set.minSevAll" },
  { id: "medium", key: "set.minSevMed" },
  { id: "high", key: "set.minSevHigh" },
]

export function SettingsPanel({ token }: { token: string }) {
  const { t, prefs, setPref, resetPrefs } = useI18n()
  // Sunucu tarafı durum: davranış profili motoru açık mı.
  const [engineOn, setEngineOn] = useState<boolean | null>(null)
  const [engineMsg, setEngineMsg] = useState<{ ok: boolean; text: string } | null>(null)
  // Sunucu tarafı durum: oto-tepki (auto-suspend) açık mı.
  const [autoSuspendOn, setAutoSuspendOn] = useState<boolean | null>(null)
  const [respondMsg, setRespondMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [initSys, setInitSys] = useState(initSystems[0].id)

  useEffect(() => {
    getBaseline()
      .then((s) => setEngineOn(s.enabled))
      .catch(() => setEngineOn(null))
    getRespond()
      .then((s) => setAutoSuspendOn(s.enabled))
      .catch(() => setAutoSuspendOn(null))
  }, [])

  const toggleEngine = useCallback(
    async (on: boolean) => {
      const tk = token.trim()
      if (!tk) return setEngineMsg({ ok: false, text: t("page.noToken") })
      if (!validToken(tk)) return setEngineMsg({ ok: false, text: t("page.badToken") })
      try {
        const r = await setBaselineEnabled(on, tk)
        setEngineMsg({ ok: r.success, text: r.message || t("page.noHttp") })
        if (r.success) setEngineOn(on)
      } catch (e) {
        setEngineMsg({ ok: false, text: `${t("page.reqFail")} ${e}` })
      }
    },
    [token, t],
  )

  const toggleAutoSuspend = useCallback(
    async (on: boolean) => {
      const tk = token.trim()
      if (!tk) return setRespondMsg({ ok: false, text: t("page.noToken") })
      if (!validToken(tk)) return setRespondMsg({ ok: false, text: t("page.badToken") })
      try {
        const r = await setRespondEnabled(on, tk)
        setRespondMsg({ ok: r.success, text: r.message || t("page.noHttp") })
        if (r.success) setAutoSuspendOn(on)
      } catch (e) {
        setRespondMsg({ ok: false, text: `${t("page.reqFail")} ${e}` })
      }
    },
    [token, t],
  )

  const onOff = (value: boolean, set: (v: boolean) => void) => (
    <>
      <Chip active={value} onClick={() => set(true)}>
        {t("set.on")}
      </Chip>
      <Chip active={!value} onClick={() => set(false)}>
        {t("set.off")}
      </Chip>
    </>
  )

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

      <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin pr-2">
        <Row label={t("set.lang")} desc={t("set.langDesc")}>
          {langs.map((l) => (
            <Chip key={l.id} active={prefs.lang === l.id} onClick={() => setPref("lang", l.id)}>
              {l.label}
            </Chip>
          ))}
        </Row>

        <Row label={t("set.defaultNav")} desc={t("set.defaultNavDesc")}>
          {navOptions.map((n) => (
            <Chip key={n} active={prefs.defaultNav === n} onClick={() => setPref("defaultNav", n)}>
              {t(`nav.${n}` as TKey)}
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

        <Row label={t("set.feedLimit")} desc={t("set.feedLimitDesc")}>
          {feedLimits.map((n) => (
            <Chip key={n} active={prefs.feedLimit === n} onClick={() => setPref("feedLimit", n)}>
              {n}
            </Chip>
          ))}
        </Row>

        <Row label={t("set.baseline")} desc={t("set.baselineDesc")}>
          {onOff(prefs.showBaseline, (v) => setPref("showBaseline", v))}
        </Row>

        <Row label={t("set.minSev")} desc={t("set.minSevDesc")}>
          {sevOptions.map((o) => (
            <Chip key={o.id} active={prefs.minSev === o.id} onClick={() => setPref("minSev", o.id)}>
              {t(o.key)}
            </Chip>
          ))}
        </Row>

        <Row label={t("set.confirmKill")} desc={t("set.confirmKillDesc")}>
          {onOff(prefs.confirmKill, (v) => setPref("confirmKill", v))}
        </Row>

        {/* --- Sunucu ayarları: backend'e yazar, token ister --- */}
        <div className="mt-4 flex items-center gap-2 border-t border-border pt-4">
          <ServerCog className="size-4 text-primary" aria-hidden />
          <h3 className="text-sm font-semibold text-foreground">{t("set.backendSection")}</h3>
        </div>

        <Row label={t("set.baselineEngine")} desc={t("set.baselineEngineDesc")}>
          {engineOn === null ? (
            <span className="text-xs text-muted-foreground">{t("common.loading")}</span>
          ) : (
            onOff(engineOn, toggleEngine)
          )}
        </Row>
        {engineMsg && (
          <p className={cn("pb-2 text-[11px]", engineMsg.ok ? "text-[#15803d]" : "text-destructive")}>
            {engineMsg.text}
          </p>
        )}

        <Row label={t("set.autoSuspend")} desc={t("set.autoSuspendDesc")}>
          {autoSuspendOn === null ? (
            <span className="text-xs text-muted-foreground">{t("common.loading")}</span>
          ) : (
            onOff(autoSuspendOn, toggleAutoSuspend)
          )}
        </Row>
        {respondMsg && (
          <p className={cn("pb-2 text-[11px]", respondMsg.ok ? "text-[#15803d]" : "text-destructive")}>
            {respondMsg.text}
          </p>
        )}

        {/* Bilgi bölümü: sistem servisi tarayıcıdan yönetilemez (arayüz
            sisteme yazmaz) — init sistemine göre hazır servis dosyası +
            kurulum komutları. */}
        <div className="py-4">
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:gap-6">
            <div className="min-w-0 sm:w-1/2">
              <p className="text-sm font-medium text-foreground">{t("set.autostart")}</p>
              <p className="mt-0.5 max-w-prose text-xs leading-relaxed text-muted-foreground">
                {t("set.autostartDesc")}
              </p>
            </div>
            <select
              value={initSys}
              onChange={(e) => setInitSys(e.target.value)}
              aria-label={t("set.initSystem")}
              className="rounded-md border border-border bg-background/60 px-2.5 py-1.5 text-xs font-medium text-foreground outline-none transition-colors hover:bg-muted/40 sm:ml-auto"
            >
              {initSystems.map((s) => (
                <option key={s.id} value={s.id}>
                  {s.label}
                </option>
              ))}
            </select>
          </div>
          <pre className="mt-2 overflow-x-auto rounded-lg border border-border bg-background/60 p-3 font-mono text-[11px] leading-relaxed text-foreground">
            {initSystems.find((s) => s.id === initSys)?.cmds}
          </pre>
        </div>
      </div>
    </section>
  )
}
