"use client"

import { useCallback, useEffect, useMemo, useState } from "react"
import { Sidebar, type NavId } from "@/components/soc/sidebar"
import { Topbar } from "@/components/soc/topbar"
import { StatCards } from "@/components/soc/stat-cards"
import { NetworkFlow } from "@/components/soc/network-flow"
import { TelemetryStream } from "@/components/soc/telemetry-stream"
import { EventContext } from "@/components/soc/event-context"
import { AlertsPanel } from "@/components/soc/alerts-panel"
import { ProcessTree } from "@/components/soc/process-tree"
import { NetworkTable } from "@/components/soc/network-table"
import { HardeningPanel } from "@/components/soc/hardening-panel"
import { ActionBar } from "@/components/soc/action-bar"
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

  // Token'ı kalıcı sakla (localStorage) — hydration sonrası oku.
  useEffect(() => {
    setToken(localStorage.getItem("sysward_token") ?? "")
  }, [])
  const saveToken = useCallback((t: string) => {
    setToken(t)
    localStorage.setItem("sysward_token", t.trim())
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
  const hardeningIssues = hardening
    ? (hardening.summary?.suid_suspicious ?? 0) +
      (hardening.summary?.ssh_issues ?? 0) +
      (hardening.summary?.exposed_ports ?? 0)
    : 0

  const act = useCallback(
    async (action: "kill" | "suspend", pid: number) => {
      const t = token.trim()
      if (!t) {
        setActionMsg({
          ok: false,
          text: "Önce üst çubuğa aksiyon token'ını girin (sunucu açılışında SYSWARD_TOKEN olarak loglanır).",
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

  const showInspector = nav === "dashboard" || nav === "alerts" || nav === "tree"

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
            {nav === "dashboard" && (
              <>
                <StatCards
                  processCount={pidMap.size}
                  zombieCount={zombieCount}
                  alerts={alerts}
                  maliciousCount={maliciousCount}
                  connectionCount={connections.length}
                  hardeningIssues={hardeningIssues}
                />
                <NetworkFlow connections={connections} />
                <div className="min-h-64 flex-1">
                  <TelemetryStream alerts={alerts} connections={connections} />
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
                search={search}
                zombieCount={zombieCount}
                selectedPid={selectedPid}
                onSelect={select}
                backendOk={backendOk}
              />
            )}
            {nav === "network" && <NetworkTable connections={connections} search={search} />}
            {nav === "hardening" && (
              <HardeningPanel report={hardening} scanning={scanning} onRescan={rescan} />
            )}
          </div>

          {/* Sağ inceleme paneli */}
          {showInspector && (
            <div className="min-h-0 lg:overflow-hidden">
              <EventContext pid={selectedPid} node={selectedNode} alerts={selectedAlerts} />
            </div>
          )}
        </div>

        <ActionBar
          pid={selectedPid}
          node={selectedNode}
          hasToken={token.trim().length > 0}
          onAction={act}
          message={actionMsg}
        />
      </div>
    </div>
  )
}
