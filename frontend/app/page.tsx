"use client"

import { useCallback, useEffect, useMemo, useState } from "react"
import { Sidebar, type NavId } from "@/components/soc/sidebar"
import { Topbar } from "@/components/soc/topbar"
import { NetworkFlow } from "@/components/soc/network-flow"
import { TopProcesses } from "@/components/soc/top-processes"
import { EventContext } from "@/components/soc/event-context"
import { AlertsPanel } from "@/components/soc/alerts-panel"
import { ProcessTree } from "@/components/soc/process-tree"
import { NetworkTable } from "@/components/soc/network-table"
import { HardeningPanel } from "@/components/soc/hardening-panel"
import { ActionBar } from "@/components/soc/action-bar"
import { ProcessDetailModal } from "@/components/soc/process-detail-modal"
import { EventsFeed } from "@/components/soc/events-feed"
import { SystemMonitor } from "@/components/soc/system-monitor"
import {
  flattenTree,
  getAlerts,
  getConnections,
  getHardening,
  getTree,
  isZombie,
  postAction,
  validToken,
  type Alert,
  type Connection,
  type HardeningReport,
  type ProcessNode,
} from "@/lib/api"

const POLL_MS = 5000

const titles: Record<NavId, string> = {
  dashboard: "Genel Bakış",
  alerts: "Anomaliler",
  tree: "Process Tree",
  network: "Network & Threat",
  hardening: "Hardening",
}

export default function Page() {
  const [nav, setNav] = useState<NavId>("dashboard")
  const [tree, setTree] = useState<ProcessNode[]>([])
  const [alerts, setAlerts] = useState<Alert[]>([])
  const [connections, setConnections] = useState<Connection[]>([])
  const [hardening, setHardening] = useState<HardeningReport | null>(null)
  const [scanning, setScanning] = useState(false)
  const [backendOk, setBackendOk] = useState(true)
  const [lastUpdate, setLastUpdate] = useState<Date | null>(null)
  const [selectedPid, setSelectedPid] = useState<number | null>(null)
  const [search, setSearch] = useState("")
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
      const [t, a, c] = await Promise.all([getTree(), getAlerts(), getConnections()])
      setTree(t)
      setAlerts(a)
      setConnections(c)
      setBackendOk(true)
      setLastUpdate(new Date())
    } catch {
      setBackendOk(false)
    }
  }, [])

  useEffect(() => {
    refresh()
    getHardening().then(setHardening).catch(() => {})
    const t = setInterval(refresh, POLL_MS)
    return () => clearInterval(t)
  }, [refresh])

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

  const act = useCallback(
    async (action: "kill" | "suspend", pid: number) => {
      const t = token.trim()
      if (!t) {
        setActionMsg({
          ok: false,
          text: "Önce üst çubuğa aksiyon token'ını girin (sunucu açılışında EMBRA_TOKEN olarak loglanır).",
        })
        return
      }
      if (!validToken(t)) {
        setActionMsg({
          ok: false,
          text: "Token geçersiz karakter içeriyor — log'daki sadece hex token'ı yapıştırın, tüm satırı değil.",
        })
        return
      }
      if (action === "kill" && !window.confirm(`PID ${pid} SIGKILL ile öldürülecek. Emin misiniz?`))
        return
      try {
        const r = await postAction(action, pid, t)
        setActionMsg({ ok: r.success, text: r.message || "HTTP yanıtı alınamadı" })
        if (r.success) refresh()
      } catch (e) {
        setActionMsg({ ok: false, text: "İstek başarısız: " + e })
      }
    },
    [token, refresh],
  )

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

  // Dashboard'da inceleme paneli yok: oradaki panellerden seçim popup
  // ile açılır; sabit boş panel yer kaplıyordu.
  const showInspector = nav === "alerts" || nav === "tree"

  return (
    <div className="flex h-dvh overflow-hidden bg-background text-foreground">
      <Sidebar
        active={nav}
        onSelect={setNav}
        badges={{ alerts: alerts.length, network: maliciousCount }}
      />

      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar
          title={titles[nav]}
          backendOk={backendOk}
          alertCount={alerts.length}
          processCount={pidMap.size}
          lastUpdate={lastUpdate}
          search={search}
          onSearch={setSearch}
          token={token}
          onToken={saveToken}
          onRefresh={refresh}
        />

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
                selectedPid={selectedPid}
                onSelect={select}
                onAction={act}
                search={search}
              />
            )}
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
                <NetworkTable connections={connections} search={search} />
              </>
            )}
            {nav === "hardening" && (
              <HardeningPanel report={hardening} scanning={scanning} onRescan={rescan} />
            )}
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

        {/* Aksiyon barı yalnız süreç seçilebilen sayfalarda görünür;
            Network/Hardening gibi sayfalarda alt bar kalabalık yapıyordu. */}
        {showInspector && (
          <ActionBar
            pid={selectedPid}
            node={selectedNode}
            hasToken={token.trim().length > 0}
            onAction={act}
            message={actionMsg}
          />
        )}
      </div>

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
