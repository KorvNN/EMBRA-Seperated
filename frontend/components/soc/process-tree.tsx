"use client"

import { useEffect, useMemo, useRef, useState } from "react"
import {
  ChevronDown,
  ChevronRight,
  FoldVertical,
  GitBranch,
  Maximize2,
  Pause,
  Play,
  UnfoldVertical,
} from "lucide-react"
import { cn } from "@/lib/utils"
import {
  isZombie,
  normalizeSeverity,
  severityColor,
  sortedChildren,
  totalSyscalls,
  type Alert,
  type ProcessNode,
  type Severity,
} from "@/lib/api"

const sevRank: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 }

// Yeni süreç vurgusunun görünür kalma süresi.
const NEW_MS = 15_000

function matchesSelf(node: ProcessNode, term: string): boolean {
  const zombieTag = isZombie(node) ? "zombi" : ""
  return `${node.name} ${node.pid} ${node.user} ${zombieTag}`.toLowerCase().includes(term)
}

function matchesSubtree(node: ProcessNode, term: string): boolean {
  if (matchesSelf(node, term)) return true
  return sortedChildren(node).some((c) => matchesSubtree(c, term))
}

function descendantCount(node: ProcessNode): number {
  let n = 0
  for (const c of Object.values(node.children ?? {})) n += 1 + descendantCount(c)
  return n
}

function collectParentPids(roots: ProcessNode[]): number[] {
  const pids: number[] = []
  const walk = (n: ProcessNode) => {
    const kids = Object.values(n.children ?? {})
    if (kids.length > 0) pids.push(n.pid)
    kids.forEach(walk)
  }
  roots.forEach(walk)
  return pids
}

// Kernel thread'leri: kthreadd (PID 2) ve tüm alt ağacı. Kullanıcı
// süreci değildirler; tree'de soluk gösterilip varsayılan katlanırlar.
const KTHREADD_PID = 2

function findNode(roots: ProcessNode[], pid: number): ProcessNode | null {
  for (const r of roots) {
    if (r.pid === pid) return r
    const found = findNode(Object.values(r.children ?? {}), pid)
    if (found) return found
  }
  return null
}

function collectKernelPids(roots: ProcessNode[]): Set<number> {
  const set = new Set<number>()
  const kthreadd = findNode(roots, KTHREADD_PID)
  if (!kthreadd) return set
  const walk = (n: ProcessNode) => {
    set.add(n.pid)
    for (const c of Object.values(n.children ?? {})) walk(c)
  }
  walk(kthreadd)
  return set
}

function TreeNode({
  node,
  term,
  selectedPid,
  onSelect,
  onDetail,
  collapsed,
  onToggle,
  alertSev,
  isNew,
  kernelPids,
}: {
  node: ProcessNode
  term: string
  selectedPid: number | null
  onSelect: (pid: number) => void
  onDetail: (pid: number) => void
  collapsed: Set<number>
  onToggle: (pid: number) => void
  alertSev: Map<number, Severity>
  isNew: (pid: number) => boolean
  kernelPids: Set<number>
}) {
  const zombie = isZombie(node)
  const kernel = kernelPids.has(node.pid)
  const allKids = sortedChildren(node)
  const kids = allKids.filter((c) => !term || matchesSubtree(c, term))
  const syscalls = totalSyscalls(node)
  const selected = selectedPid === node.pid
  // Arama aktifken eşleşmeler görünür kalmalı; kapalılık yok sayılır.
  const isCollapsed = !term && collapsed.has(node.pid)
  const sev = alertSev.get(node.pid)
  // Kernel thread'ler çok sık doğup öldüğünden "yeni" vurgusu gürültü olur.
  const fresh = isNew(node.pid) && !kernel

  return (
    <li>
      <div
        className={cn(
          "group flex w-full items-center gap-1 rounded-md pr-2 transition-colors hover:bg-muted/40",
          selected && "bg-sidebar-accent ring-1 ring-primary/30",
          zombie && "opacity-60",
          kernel && !selected && "opacity-55",
        )}
      >
        {allKids.length > 0 ? (
          <button
            type="button"
            onClick={() => onToggle(node.pid)}
            className="shrink-0 rounded p-1 text-muted-foreground hover:bg-muted hover:text-foreground"
            aria-label={isCollapsed ? "Alt süreçleri göster" : "Alt süreçleri gizle"}
          >
            {isCollapsed ? (
              <ChevronRight className="size-3.5" aria-hidden />
            ) : (
              <ChevronDown className="size-3.5" aria-hidden />
            )}
          </button>
        ) : (
          <span className="size-[22px] shrink-0" aria-hidden />
        )}

        <button
          type="button"
          onClick={() => onSelect(node.pid)}
          onDoubleClick={() => onDetail(node.pid)}
          className="flex min-w-0 flex-1 flex-wrap items-center gap-x-2 py-1 text-left font-mono text-xs"
        >
          {fresh && (
            <span
              className="size-1.5 shrink-0 animate-pulse rounded-full"
              style={{ backgroundColor: "var(--blueberry-skin)" }}
              title="Yeni süreç"
            />
          )}
          <span className={cn("font-semibold text-foreground", zombie && "line-through")}>
            {node.name}
          </span>
          <span className="text-muted-foreground">[{node.pid}]</span>
          <span style={{ color: "var(--blueberry-skin)" }}>{node.user}</span>
          {kernel && (
            <span className="rounded-full border border-border bg-muted/60 px-1.5 py-0.5 text-[9px] font-medium uppercase tracking-wide text-muted-foreground">
              kernel
            </span>
          )}
          {sev && (
            <span
              className="rounded-full px-1.5 py-0.5 text-[9px] font-semibold uppercase"
              style={{
                backgroundColor: `color-mix(in oklab, ${severityColor[sev]} 16%, transparent)`,
                color: severityColor[sev],
              }}
            >
              {sev}
            </span>
          )}
          {zombie && (
            <span className="rounded-full border border-destructive/40 bg-destructive/15 px-2 py-0.5 text-[10px] font-semibold uppercase text-destructive">
              Zombi
            </span>
          )}
          {syscalls > 0 && (
            <span className="text-[10px] text-muted-foreground">
              {syscalls.toLocaleString("tr-TR")} syscall
            </span>
          )}
          {isCollapsed && allKids.length > 0 && (
            <span className="rounded bg-muted/60 px-1.5 py-0.5 text-[10px] text-muted-foreground">
              +{descendantCount(node)} alt süreç
            </span>
          )}
        </button>

        {/* Detay popup'ı: hover'da görünür; çift tık da aynı işi yapar */}
        <button
          type="button"
          onClick={() => onDetail(node.pid)}
          className="shrink-0 rounded p-1 text-muted-foreground opacity-0 transition-opacity hover:bg-muted hover:text-foreground group-hover:opacity-100"
          title="Detaylı görünümü aç (event geçmişi + zaman damgaları)"
          aria-label={`PID ${node.pid} detayını aç`}
        >
          <Maximize2 className="size-3.5" aria-hidden />
        </button>
      </div>

      {!isCollapsed && kids.length > 0 && (
        <ul className="ml-[11px] border-l border-dashed border-border pl-3">
          {kids.map((c) => (
            <TreeNode
              key={c.pid}
              node={c}
              term={term}
              selectedPid={selectedPid}
              onSelect={onSelect}
              onDetail={onDetail}
              collapsed={collapsed}
              onToggle={onToggle}
              alertSev={alertSev}
              isNew={isNew}
              kernelPids={kernelPids}
            />
          ))}
        </ul>
      )}
    </li>
  )
}

export function ProcessTree({
  roots,
  alerts,
  search,
  zombieCount,
  selectedPid,
  onSelect,
  onDetail,
  backendOk,
}: {
  roots: ProcessNode[]
  alerts: Alert[]
  search: string
  zombieCount: number
  selectedPid: number | null
  onSelect: (pid: number) => void
  onDetail: (pid: number) => void
  backendOk: boolean
}) {
  const term = search.trim().toLowerCase()

  // Duraklat: canlı sistemde süreçler her poll'da doğup öldüğü için
  // satırlar kayar; incelerken ağacı dondurmak gerekir.
  const [paused, setPaused] = useState(false)
  const [snapshot, setSnapshot] = useState<ProcessNode[]>(roots)
  useEffect(() => {
    if (!paused) setSnapshot(roots)
  }, [roots, paused])

  const [collapsed, setCollapsed] = useState<Set<number>>(new Set())
  const toggle = (pid: number) =>
    setCollapsed((prev) => {
      const s = new Set(prev)
      if (s.has(pid)) s.delete(pid)
      else s.add(pid)
      return s
    })

  // Kernel thread ağacı (kthreadd + altı) soluk gösterilir ve varsayılan
  // katlanır — kworker'lar tree'yi kalabalıklaştırıp sürekli kaydırıyordu.
  const kernelPids = useMemo(() => collectKernelPids(snapshot), [snapshot])
  const kthreaddCollapsed = useRef(false)
  useEffect(() => {
    if (!kthreaddCollapsed.current && findNode(snapshot, KTHREADD_PID)) {
      setCollapsed((prev) => new Set(prev).add(KTHREADD_PID))
      kthreaddCollapsed.current = true
    }
  }, [snapshot])

  // Yeni süreç tespiti: her PID'in ilk görüldüğü an. İlk yüklemedeki
  // süreçler "yeni" sayılmaz (stamp 0).
  const firstSeen = useRef<Map<number, number>>(new Map())
  const mounted = useRef(false)
  useEffect(() => {
    const stamp = mounted.current ? Date.now() : 0
    const next = new Map<number, number>()
    const walk = (n: ProcessNode) => {
      next.set(n.pid, firstSeen.current.get(n.pid) ?? stamp)
      for (const c of Object.values(n.children ?? {})) walk(c)
    }
    roots.forEach(walk)
    firstSeen.current = next
    mounted.current = true
  }, [roots])
  const isNew = (pid: number) => {
    const t = firstSeen.current.get(pid) ?? 0
    return t > 0 && Date.now() - t < NEW_MS
  }

  // PID → en yüksek alarm severity'si (satır rozetleri için).
  const alertSev = useMemo(() => {
    const m = new Map<number, Severity>()
    for (const a of alerts) {
      const s = normalizeSeverity(a.severity)
      const cur = m.get(a.pid)
      if (!cur || sevRank[s] > sevRank[cur]) m.set(a.pid, s)
    }
    return m
  }, [alerts])

  const visibleRoots = [...snapshot]
    .sort((a, b) => a.pid - b.pid)
    .filter((r) => !term || matchesSubtree(r, term))

  const totalCount = useMemo(
    () => snapshot.reduce((n, r) => n + 1 + descendantCount(r), 0),
    [snapshot],
  )

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-3 flex flex-wrap items-center gap-2">
        <GitBranch className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">Process Tree</h2>
        <span className="font-mono text-[11px] text-muted-foreground">
          {totalCount.toLocaleString("tr-TR")} süreç · zombi:{" "}
          <span className={zombieCount ? "text-destructive" : ""}>{zombieCount}</span>
          {term && " · filtre aktif"}
        </span>

        <div className="ml-auto flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setCollapsed(new Set())}
            className="inline-flex items-center gap-1 rounded-md border border-border bg-background/60 px-2 py-1 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
            title="Tüm dalları aç"
          >
            <UnfoldVertical className="size-3.5" aria-hidden />
            Aç
          </button>
          <button
            type="button"
            onClick={() => setCollapsed(new Set(collectParentPids(snapshot)))}
            className="inline-flex items-center gap-1 rounded-md border border-border bg-background/60 px-2 py-1 text-[11px] text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
            title="Tüm dalları kapat"
          >
            <FoldVertical className="size-3.5" aria-hidden />
            Kapat
          </button>
          <button
            type="button"
            onClick={() => setPaused((p) => !p)}
            className={cn(
              "inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] transition-colors",
              paused
                ? "border-primary/40 bg-primary/10 text-primary"
                : "border-border bg-background/60 text-muted-foreground hover:bg-muted hover:text-foreground",
            )}
            title={paused ? "Canlı güncellemeye dön" : "Ağacı dondur (satır kaymasını durdurur)"}
          >
            {paused ? (
              <>
                <Play className="size-3.5" aria-hidden />
                Devam
              </>
            ) : (
              <>
                <Pause className="size-3.5" aria-hidden />
                Duraklat
              </>
            )}
          </button>
        </div>
      </div>

      {paused && (
        <p className="mb-2 rounded-md border border-primary/20 bg-primary/5 px-2 py-1 text-[11px] text-primary">
          Ağaç donduruldu — yeni süreçler listeye eklenmiyor. Sağ paneldeki detaylar canlı kalır.
        </p>
      )}

      <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin">
        {snapshot.length === 0 ? (
          <p className="py-6 text-center text-sm text-muted-foreground">
            {backendOk ? "Yükleniyor…" : "Backend'e ulaşılamıyor."}
          </p>
        ) : visibleRoots.length === 0 ? (
          <p className="py-6 text-center text-sm text-muted-foreground">Aramayla eşleşen süreç yok.</p>
        ) : (
          <ul>
            {visibleRoots.map((r) => (
              <TreeNode
                key={r.pid}
                node={r}
                term={term}
                selectedPid={selectedPid}
                onSelect={onSelect}
                onDetail={onDetail}
                collapsed={collapsed}
                onToggle={toggle}
                alertSev={alertSev}
                isNew={isNew}
                kernelPids={kernelPids}
              />
            ))}
          </ul>
        )}
      </div>
    </section>
  )
}
