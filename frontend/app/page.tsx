"use client"

import { useCallback, useEffect, useMemo, useState } from "react"
import { Sidebar, type NavId } from "@/components/panels/sidebar"
import { Topbar } from "@/components/panels/topbar"
import { NetworkFlow } from "@/components/panels/network-flow"
import { TopProcesses } from "@/components/panels/top-processes"
import { EventContext } from "@/components/panels/event-context"
import { AlertsPanel } from "@/components/panels/alerts-panel"
import { ProcessTree } from "@/components/panels/process-tree"
import { NetworkTable } from "@/components/panels/network-table"
import { HardeningPanel } from "@/components/panels/hardening-panel"
import { ActionBar } from "@/components/panels/action-bar"
import { ProcessDetailModal } from "@/components/panels/process-detail-modal"
import { EventsFeed } from "@/components/panels/events-feed"
import { SystemMonitor } from "@/components/panels/system-monitor"
import { SettingsPanel } from "@/components/panels/settings-panel"
import { BaselinePanel } from "@/components/panels/baseline-panel"
import { NoveltyPanel } from "@/components/panels/novelty-panel"
import { ThreatIntelPanel } from "@/components/panels/threat-intel-panel"
import { ConfirmDialog } from "@/components/panels/confirm-dialog"
import { PrefsProvider, useI18n } from "@/lib/i18n"
import {
  approveBaseline,
  flattenTree,
  getAlerts,
  getConnections,
  getHardening,
  clearAlerts,
  getTimelineAlerts,
  getTree,
  isZombie,
  normalizeSeverity,
  postAction,
  validToken,
  type Alert,
  type Connection,
  type HardeningReport,
  type ProcessNode,
} from "@/lib/api"

const sevRank = { low: 0, medium: 1, high: 2, critical: 3 } as const

// URL hash'inde taşınabilen görünümler (refresh aynı sekmede kalsın diye).
const navIds: NavId[] = [
  "dashboard",
  "alerts",
  "baseline",
  "novelty",
  "tree",
  "network",
  "intel",
  "hardening",
  "settings",
]

export default function Page() {
  return (
    <PrefsProvider>
      <Console />
    </PrefsProvider>
  )
}

function Console() {
  const { t, prefs, hydrated } = useI18n()
  const [nav, setNav] = useState<NavId>("dashboard")
  // Açılış görünümü: URL hash'i (#network gibi) varsa o kazanır; yoksa
  // açılış tercihi hydration sonrası bir kez uygulanır.
  const [navApplied, setNavApplied] = useState(false)
  useEffect(() => {
    if (hydrated && !navApplied) {
      const fromHash = window.location.hash.slice(1) as NavId
      setNav(navIds.includes(fromHash) ? fromHash : prefs.defaultNav)
      setNavApplied(true)
    }
  }, [hydrated, navApplied, prefs.defaultNav])
  // Sekme değişince hash replaceState ile güncellenir (geçmişe yazmaz).
  const goNav = useCallback((id: NavId) => {
    setNav(id)
    window.history.replaceState(null, "", `#${id}`)
  }, [])
  const [tree, setTree] = useState<ProcessNode[]>([])
  const [rawAlerts, setRawAlerts] = useState<Alert[]>([])
  const [connections, setConnections] = useState<Connection[]>([])
  const [hardening, setHardening] = useState<HardeningReport | null>(null)
  const [scanning, setScanning] = useState(false)
  const [backendOk, setBackendOk] = useState(true)
  const [selectedPid, setSelectedPid] = useState<number | null>(null)
  const search = ""
  const [token, setToken] = useState("")
  const [actionMsg, setActionMsg] = useState<{ ok: boolean; text: string } | null>(null)
  const [detailOpen, setDetailOpen] = useState(false)

  // Token'ı kalıcı sakla (localStorage) — hydration sonrası oku.
  useEffect(() => {
    setToken(localStorage.getItem("embra_token") ?? "")
  }, [])
  const saveToken = useCallback((t: string) => {
    setToken(t)
    localStorage.setItem("embra_token", t.trim())
  }, [])

  const refresh = useCallback(async () => {
    try {
      // Sigma/baseline alarmları timeline'dan gelir (type=alert), rules
      // engine'in anlık listesiyle tek listede birleşir.
      const [t, a, c, sig] = await Promise.all([
        getTree(),
        getAlerts(),
        getConnections(),
        getTimelineAlerts().catch(() => []),
      ])
      setTree(t)
      // Davranış profili sapmaları YALNIZ canlı motordan gelir: "Profile
      // ekle" onayından sonraki değerlendirmede kendiliğinden düşerler.
      // Timeline'daki baseline kayıtları tarihçedir (event akışında durur),
      // paneli doldurmaz. Diğer kaynaklarda timeline sürümü önceliklidir
      // (zaman damgası taşır); ×N eki karşılaştırmadan atılır.
      const hist = sig.filter((s) => s.source !== "baseline")
      const seen = new Set(hist.map((s) => `${s.pid}:${s.reason.replace(/ \(×\d+\)$/, "")}`))
      const live = a.filter((x) => !seen.has(`${x.pid}:${x.reason}`))
      setRawAlerts([...hist, ...live])
      setConnections(c)
      setBackendOk(true)
    } catch {
      setBackendOk(false)
    }
  }, [])

  useEffect(() => {
    refresh()
    getHardening().then(setHardening).catch(() => {})
    const timer = setInterval(refresh, prefs.pollMs)
    return () => clearInterval(timer)
  }, [refresh, prefs.pollMs])

  // Ayarlardaki filtreler: baseline gürültüsü + minimum önem eşiği.
  // Ham liste ayrı tutulur ki ayar değişince yeniden fetch gerekmesin.
  const alerts = useMemo(
    () =>
      rawAlerts.filter(
        (a) =>
          (prefs.showBaseline || a.source !== "baseline") &&
          sevRank[normalizeSeverity(a.severity)] >= sevRank[prefs.minSev],
      ),
    [rawAlerts, prefs.showBaseline, prefs.minSev],
  )

  const rescan = useCallback(async () => {
    setScanning(true)
    try {
      setHardening(await getHardening(true))
    } catch {
      setBackendOk(false)
    } finally {
      setScanning(false)
    }
  }, [])

  const pidMap = useMemo(() => flattenTree(tree), [tree])
  // Ağ tablosu için PID → gerçek süreç adı (eBPF comm'u thread adıdır).
  const procNames = useMemo(() => {
    const m = new Map<number, string>()
    for (const [pid, n] of pidMap) m.set(pid, n.name)
    return m
  }, [pidMap])
  const selectedNode = selectedPid != null ? (pidMap.get(selectedPid) ?? null) : null
  const selectedAlerts = useMemo(
    () => alerts.filter((a) => a.pid === selectedPid),
    [alerts, selectedPid],
  )

  const zombieCount = useMemo(() => {
    let n = 0
    for (const node of pidMap.values()) if (isZombie(node)) n++
    return n
  }, [pidMap])
  const maliciousCount = connections.filter((c) => c.threat_status === "malicious").length

  // SONLANDIR onayı stilli diyalogla sorulur (window.confirm değil).
  const [pendingKill, setPendingKill] = useState<number | null>(null)
  const doAct = useCallback(
    async (action: "kill" | "suspend" | "resume", pid: number) => {
      try {
        const r = await postAction(action, pid, token.trim())
        setActionMsg({ ok: r.success, text: r.message || t("page.noHttp") })
        if (r.success) refresh()
      } catch (e) {
        setActionMsg({ ok: false, text: `${t("page.reqFail")} ${e}` })
      }
    },
    [token, refresh, t],
  )
  const act = useCallback(
    async (action: "kill" | "suspend" | "resume", pid: number) => {
      const tk = token.trim()
      if (!tk) {
        setActionMsg({ ok: false, text: t("page.noToken") })
        return
      }
      if (!validToken(tk)) {
        setActionMsg({ ok: false, text: t("page.badToken") })
        return
      }
      if (action === "kill" && prefs.confirmKill) {
        setPendingKill(pid)
        return
      }
      doAct(action, pid)
    },
    [token, t, prefs.confirmKill, doAct],
  )

  // Baseline onayı: alarmın syscall'ları sürecin normal profiline işlenir.
  // Token doğrulaması kill/suspend ile aynı; sonuç mesajı paneline döner.
  const approve = useCallback(
    async (a: Alert): Promise<{ ok: boolean; text: string }> => {
      const tk = token.trim()
      if (!tk) return { ok: false, text: t("page.noToken") }
      if (!validToken(tk)) return { ok: false, text: t("page.badToken") }
      try {
        const r = await approveBaseline(a.process, a.syscalls, tk)
        return { ok: r.success, text: r.message || t("page.noHttp") }
      } catch (e) {
        return { ok: false, text: `${t("page.reqFail")} ${e}` }
      }
    },
    [token, t],
  )

  // Geçmiş anomalileri sil: timeline'dan alarm + yüksek/kritik event kayıtları
  // temizlenir. Token gerekir (kalıcı veri siler); sonrası panel yenilenir.
  const clearAnoms = useCallback(async (): Promise<{ ok: boolean; text: string }> => {
    const tk = token.trim()
    if (!tk) return { ok: false, text: t("page.noToken") }
    if (!validToken(tk)) return { ok: false, text: t("page.badToken") }
    try {
      const r = await clearAlerts(tk)
      if (r.success) refresh()
      return { ok: r.success, text: r.message || t("page.noHttp") }
    } catch (e) {
      return { ok: false, text: `${t("page.reqFail")} ${e}` }
    }
  }, [token, t, refresh])

  const select = useCallback((pid: number) => {
    setSelectedPid(pid)
    setActionMsg(null)
  }, [])

  // Seç + detay popup'ını aç (tree'de çift tık / feed'de tık).
  const inspect = useCallback(
    (pid: number) => {
      select(pid)
      setDetailOpen(true)
    },
    [select],
  )

  // İnceleme paneli yalnız Anomaliler ve Süreç Ağacı'nda; dashboard'da
  // seçim popup ile açılır.
  const showInspector = nav === "alerts" || nav === "tree"

  return (
    <div className="flex h-dvh overflow-hidden bg-background text-foreground">
      <Sidebar
        active={nav}
        onSelect={goNav}
        badges={{ alerts: alerts.length, network: maliciousCount }}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar title={t(`nav.${nav}`)} backendOk={backendOk} token={token} onToken={saveToken} />

        <div
          className={
            "grid min-h-0 flex-1 grid-cols-1 gap-4 overflow-y-auto scrollbar-thin p-4 lg:overflow-hidden " +
            (showInspector ? "lg:grid-cols-[1fr_340px]" : "")
          }
        >
          {/* Orta kolon */}
          <div className="flex min-w-0 flex-col gap-4 lg:min-h-0 lg:overflow-y-auto scrollbar-thin">
            {/* Dashboard: özet kartlar + "kim kaynak yakıyor" (En Aktif
                Süreçler) ve "ne oluyor" (Kernel Event Akışı) yan yana.
                İki panelde de satıra tıklamak süreç detay popup'ını açar. */}
            {nav === "dashboard" && (
              <>
                <SystemMonitor />
                <div className="grid min-h-64 flex-1 grid-cols-1 gap-4 xl:grid-cols-2">
                  <TopProcesses roots={tree} onInspect={inspect} />
                  <EventsFeed onInspect={inspect} />
                </div>
              </>
            )}
            {nav === "alerts" && (
              <AlertsPanel
                alerts={alerts}
                nodes={pidMap}
                onSelect={select}
                onAction={act}
                onApprove={approve}
                onClear={clearAnoms}
                search={search}
              />
            )}
            {nav === "baseline" && <BaselinePanel token={token} />}
            {nav === "novelty" && <NoveltyPanel token={token} />}
            {nav === "tree" && (
              <ProcessTree
                roots={tree}
                alerts={alerts}
                search={search}
                zombieCount={zombieCount}
                selectedPid={selectedPid}
                onSelect={select}
                onDetail={inspect}
                backendOk={backendOk}
              />
            )}
            {nav === "network" && (
              <>
                <NetworkFlow connections={connections} />
                <NetworkTable connections={connections} search={search} names={procNames} />
              </>
            )}
            {nav === "intel" && <ThreatIntelPanel />}
            {nav === "hardening" && (
              <HardeningPanel report={hardening} scanning={scanning} onRescan={rescan} />
            )}
            {nav === "settings" && <SettingsPanel token={token} />}
          </div>

          {/* Sağ inceleme paneli */}
          {showInspector && (
            <div className="min-h-0 lg:overflow-hidden">
              <EventContext
                pid={selectedPid}
                node={selectedNode}
                alerts={selectedAlerts}
                onDetail={() => setDetailOpen(true)}
              />
            </div>
          )}
        </div>

        {/* Aksiyon barı yalnız Süreç Ağacı'nda; Anomaliler'de aksiyon
            butonları satır içindedir. */}
        {nav === "tree" && (
          <ActionBar
            pid={selectedPid}
            node={selectedNode}
            hasToken={token.trim().length > 0}
            onAction={act}
            message={actionMsg}
          />
        )}
      </div>

      <ConfirmDialog
        open={pendingKill != null}
        title={t("act.kill")}
        text={pendingKill != null ? t("page.confirmKill", { pid: pendingKill }) : ""}
        confirmLabel={t("act.kill")}
        danger
        onConfirm={() => {
          if (pendingKill != null) doAct("kill", pendingKill)
          setPendingKill(null)
        }}
        onCancel={() => setPendingKill(null)}
      />

      {detailOpen && selectedPid != null && (
        <ProcessDetailModal
          pid={selectedPid}
          node={selectedNode}
          alerts={selectedAlerts}
          onClose={() => setDetailOpen(false)}
        />
      )}
    </div>
  )
}
