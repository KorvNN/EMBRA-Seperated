"use client"

import { GitBranch } from "lucide-react"
import { cn } from "@/lib/utils"
import { isZombie, sortedChildren, totalSyscalls, type ProcessNode } from "@/lib/api"

function matchesSelf(node: ProcessNode, term: string): boolean {
  const zombieTag = isZombie(node) ? "zombi" : ""
  return `${node.name} ${node.pid} ${node.user} ${zombieTag}`.toLowerCase().includes(term)
}

function matchesSubtree(node: ProcessNode, term: string): boolean {
  if (matchesSelf(node, term)) return true
  return sortedChildren(node).some((c) => matchesSubtree(c, term))
}

function TreeNode({
  node,
  term,
  selectedPid,
  onSelect,
}: {
  node: ProcessNode
  term: string
  selectedPid: number | null
  onSelect: (pid: number) => void
}) {
  const zombie = isZombie(node)
  const children = sortedChildren(node).filter((c) => !term || matchesSubtree(c, term))
  const syscalls = totalSyscalls(node)
  const selected = selectedPid === node.pid

  return (
    <li>
      <button
        type="button"
        onClick={() => onSelect(node.pid)}
        className={cn(
          "flex w-full flex-wrap items-center gap-x-2 rounded-md px-2 py-1 text-left font-mono text-xs transition-colors hover:bg-muted/40",
          selected && "bg-sidebar-accent",
          zombie && "opacity-60",
        )}
      >
        <span className={cn("font-semibold text-foreground", zombie && "line-through")}>
          ▶ {node.name}
        </span>
        <span className="text-muted-foreground">[PID {node.pid}]</span>
        <span style={{ color: "var(--blueberry-skin)" }}>{node.user}</span>
        {zombie && (
          <span className="rounded-full border border-destructive/40 bg-destructive/15 px-2 py-0.5 text-[10px] font-semibold uppercase not-italic text-destructive no-underline">
            Zombi
          </span>
        )}
        {syscalls > 0 && (
          <span className="text-[10px] text-muted-foreground">
            · {syscalls.toLocaleString("tr-TR")} syscall
          </span>
        )}
      </button>
      {children.length > 0 && (
        <ul className="ml-3 border-l border-dashed border-border pl-3">
          {children.map((c) => (
            <TreeNode key={c.pid} node={c} term={term} selectedPid={selectedPid} onSelect={onSelect} />
          ))}
        </ul>
      )}
    </li>
  )
}

export function ProcessTree({
  roots,
  search,
  zombieCount,
  selectedPid,
  onSelect,
  backendOk,
}: {
  roots: ProcessNode[]
  search: string
  zombieCount: number
  selectedPid: number | null
  onSelect: (pid: number) => void
  backendOk: boolean
}) {
  const term = search.trim().toLowerCase()
  const visibleRoots = [...roots]
    .sort((a, b) => a.pid - b.pid)
    .filter((r) => !term || matchesSubtree(r, term))

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-3 flex items-center gap-2">
        <GitBranch className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">Process Tree</h2>
        <span className="ml-auto font-mono text-[11px] text-muted-foreground">
          zombi: <span className={zombieCount ? "text-destructive" : ""}>{zombieCount}</span>
          {term && " · filtre aktif"}
        </span>
      </div>

      <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin">
        {roots.length === 0 ? (
          <p className="py-6 text-center text-sm text-muted-foreground">
            {backendOk ? "Yükleniyor…" : "Backend'e ulaşılamıyor."}
          </p>
        ) : visibleRoots.length === 0 ? (
          <p className="py-6 text-center text-sm text-muted-foreground">Aramayla eşleşen süreç yok.</p>
        ) : (
          <ul>
            {visibleRoots.map((r) => (
              <TreeNode key={r.pid} node={r} term={term} selectedPid={selectedPid} onSelect={onSelect} />
            ))}
          </ul>
        )}
      </div>
    </section>
  )
}
