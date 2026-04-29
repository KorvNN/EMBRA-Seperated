"use client"

// Genel Bakış — "Sistem Kaynakları" telemetri paneli.
//
// Sol: her hesap birimi (CPU / RAM / GPU) bir radyal gösterge (dial); yük
// arttıkça yay dolar, renk sakin maviden altına, kritikte kırmızıya döner.
// Sağ: makinenin tam künyesi (ana makine, uptime, OS, kernel, işlemci…).
// Başlıkta küçük bir CPU izi geçmişi gösterir. Dial altı satırlarda geçen
// bilgiler (kullanılan bellek gibi) künyede yinelenmez.

import { useEffect, useState } from "react"
import { Boxes, Cpu, MemoryStick, MonitorDot } from "lucide-react"
import { useI18n } from "@/lib/i18n"
import { getSystem, type Gpu, type SystemReport } from "@/lib/api"

const POLL_MS = 3000
const HIST = 40 // başlıktaki mini iz için tutulan örnek sayısı

function loadColor(pct: number): string {
  if (pct >= 90) return "var(--danger)"
  if (pct >= 70) return "var(--gold)"
  return "var(--chart-5)"
}

const fmtGB = (kb: number) => (kb / 1024 / 1024).toFixed(1)
const fmtVram = (mb: number) => (mb >= 1024 ? `${(mb / 1024).toFixed(1)}G` : `${mb}M`)

function fmtUptime(sec: number): string {
  const d = Math.floor(sec / 86400)
  const h = Math.floor((sec % 86400) / 3600)
  const m = Math.floor((sec % 3600) / 60)
  const p: string[] = []
  if (d > 0) p.push(`${d}g`)
  if (d > 0 || h > 0) p.push(`${h}s`)
  p.push(`${m}d`)
  return p.join(" ")
}

// Açılış anı = şimdi − uptime; sistemin ne zaman boot ettiğini gösterir.
function bootTime(sec: number): string {
  const d = new Date(Date.now() - sec * 1000)
  return d.toLocaleString("tr-TR", {
    day: "2-digit", month: "2-digit", hour: "2-digit", minute: "2-digit",
  })
}

// ---- Radyal gösterge -------------------------------------------------------
const R = 34
const C = 2 * Math.PI * R
const ARC = C * 0.75

function Dial({
  icon: Icon,
  unit,
  pct,
  lines,
}: {
  icon: typeof Cpu
  unit: string
  pct: number
  lines: string[]
}) {
  const color = loadColor(pct)
  const clamped = Math.min(100, Math.max(0, pct))
  return (
    <div className="flex flex-col items-center gap-1.5 text-center">
      <div className="relative size-[82px]">
        <svg viewBox="0 0 80 80" className="size-full rotate-[135deg]">
          <circle
            cx="40" cy="40" r={R} fill="none" stroke="var(--secondary)"
            strokeWidth="6" strokeLinecap="round" strokeDasharray={`${ARC} ${C}`}
          />
          <circle
            cx="40" cy="40" r={R} fill="none" stroke={color}
            strokeWidth="6" strokeLinecap="round"
            strokeDasharray={`${(ARC * clamped) / 100} ${C}`}
            className="transition-[stroke-dasharray,stroke] duration-700 ease-out motion-reduce:transition-none"
          />
        </svg>
        <div className="absolute inset-0 flex flex-col items-center justify-center">
          <span className="font-mono text-lg font-bold leading-none tabular-nums" style={{ color }}>
            {pct.toFixed(0)}
            <span className="text-[10px] font-medium text-muted-foreground">%</span>
          </span>
          <span className="mt-1 flex max-w-[74px] items-center gap-0.5 truncate text-[10px] font-semibold uppercase tracking-wide text-muted-foreground">
            <Icon className="size-3 shrink-0" aria-hidden />
            {unit}
          </span>
        </div>
      </div>
      <div className="space-y-0.5">
        {lines.map((l, i) => (
          <p
            key={i}
            className={
              "font-mono leading-tight " +
              (i === 0 ? "text-[11px] text-foreground/90" : "text-[10px] text-muted-foreground")
            }
          >
            {l}
          </p>
        ))}
      </div>
    </div>
  )
}

// ---- Başlıktaki mini CPU izi ----------------------------------------------
function MiniTrace({ data }: { data: number[] }) {
  const W = 96
  const H = 22
  if (data.length < 2) return <div style={{ width: W, height: H }} aria-hidden />
  const pts = data
    .map((v, i) => `${((i / (data.length - 1)) * W).toFixed(1)},${(H - (v / 100) * H).toFixed(1)}`)
    .join(" ")
  return (
    <svg viewBox={`0 0 ${W} ${H}`} width={W} height={H} className="shrink-0" aria-hidden>
      <polygon points={`0,${H} ${pts} ${W},${H}`} fill="var(--chart-5)" opacity="0.15" />
      <polyline
        points={pts} fill="none" stroke="var(--chart-5)" strokeWidth="1.25"
        strokeLinejoin="round" vectorEffect="non-scaling-stroke"
      />
    </svg>
  )
}

// ---- Künye satırı ----------------------------------------------------------
function Info({ label, value, wide }: { label: string; value: string; wide?: boolean }) {
  return (
    <div className={"min-w-0 " + (wide ? "col-span-2 sm:col-span-3" : "")}>
      <dt className="text-[9px] font-semibold uppercase tracking-[0.1em] text-muted-foreground/70">
        {label}
      </dt>
      <dd className="truncate font-mono text-[11px] text-foreground" title={value}>
        {value || "—"}
      </dd>
    </div>
  )
}

function gpuUnit(g: Gpu): string {
  const m = g.name.match(/RTX\s?\d{3,4}\w*|GTX\s?\d{3,4}\w*|RX\s?\d{3,4}\w*|\d{3,4}M\b/i)
  return (m?.[0] ?? g.vendor.toUpperCase()).replace(/\s+/g, " ")
}

export function SystemMonitor() {
  const { t } = useI18n()
  const [sys, setSys] = useState<SystemReport | null>(null)
  const [err, setErr] = useState(false)
  const [cpuHist, setCpuHist] = useState<number[]>([])

  useEffect(() => {
    let alive = true
    const load = () =>
      getSystem()
        .then((s) => {
          if (!alive) return
          setSys(s)
          setErr(false)
          setCpuHist((h) => [...h, s.metrics.cpu_percent].slice(-HIST))
        })
        .catch(() => alive && setErr(true))
    load()
    const t = setInterval(load, POLL_MS)
    return () => {
      alive = false
      clearInterval(t)
    }
  }, [])

  const s = sys?.specs
  const m = sys?.metrics
  const gpus = m?.gpus ?? []

  return (
    <section className="glass overflow-hidden rounded-2xl border border-border">
      {/* Başlık: durum + başlık + mini CPU izi */}
      <div className="flex items-center gap-2 border-b border-border/60 px-4 py-2">
        <span className="size-1.5 rounded-full bg-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">{t("mon.title")}</h2>
        <div className="ml-auto flex items-center gap-2">
          {m && <MiniTrace data={cpuHist} />}
          {m && (
            <span className="font-mono text-[10px] text-muted-foreground">
              CPU {m.cpu_percent.toFixed(0)}%
            </span>
          )}
        </div>
      </div>

      {err && !sys ? (
        <p className="px-4 py-8 text-center text-xs text-muted-foreground">
          {t("mon.err")}
        </p>
      ) : !m || !s ? (
        <p className="px-4 py-8 text-center text-xs text-muted-foreground">{t("mon.wait")}</p>
      ) : (
        <div className="flex flex-col gap-5 px-4 py-4 lg:flex-row lg:items-center lg:gap-6">
          {/* Sol: dial kümesi */}
          <div className="flex flex-wrap justify-around gap-x-5 gap-y-5 lg:justify-start">
            <Dial
              icon={Cpu} unit="CPU" pct={m.cpu_percent}
              lines={[
                m.cpu_freq_mhz > 0 ? `${(m.cpu_freq_mhz / 1000).toFixed(1)} GHz` : `${s.cpu_cores} ${t("mon.cores")}`,
                m.cpu_temp_c > 0 ? `${m.cpu_temp_c.toFixed(0)}°C` : " ",
              ]}
            />
            <Dial
              icon={MemoryStick} unit="RAM" pct={m.mem_percent}
              lines={[
                `${fmtGB(m.mem_used_kb)} / ${fmtGB(m.mem_total_kb)} GB`,
                m.swap_total_kb > 0 ? `swap ${fmtGB(m.swap_used_kb)} GB` : " ",
              ]}
            />
            {gpus.map((g, i) => (
              <Dial
                key={i} icon={MonitorDot} unit={gpuUnit(g)} pct={g.busy_percent}
                lines={[
                  g.vram_total_mb > 0 ? `${fmtVram(g.vram_used_mb)} / ${fmtVram(g.vram_total_mb)}B` : "VRAM —",
                  g.temp_c > 0 ? `${g.temp_c.toFixed(0)}°C` : " ",
                ]}
              />
            ))}
          </div>

          <div className="hidden w-px shrink-0 self-stretch bg-border/60 lg:block" aria-hidden />

          {/* Sağ: süreç sayacı (kendi container'ı) + makine künyesi */}
          <div className="flex min-w-0 flex-1 flex-col justify-center gap-3.5">
            {/* Süreç sayacı — künyeden ayrı, öne çıkan küçük kutu */}
            <div className="flex items-center gap-3 rounded-xl border border-border/70 bg-secondary/30 px-3.5 py-2">
              <Boxes className="size-5 shrink-0 text-primary" aria-hidden />
              <div className="flex items-baseline gap-1.5 font-mono">
                <span
                  className="text-lg font-bold tabular-nums"
                  style={{ color: "var(--event-exec)" }}
                >
                  {m.procs_running}
                </span>
                <span className="text-[10px] tracking-wide text-muted-foreground">{t("mon.running")}</span>
                <span className="mx-1 text-border">·</span>
                <span className="text-lg font-bold tabular-nums text-foreground">{m.procs_total}</span>
                <span className="text-[10px] tracking-wide text-muted-foreground">{t("mon.tasks")}</span>
              </div>
            </div>

            <dl className="grid grid-cols-2 gap-x-5 gap-y-3 sm:grid-cols-3">
              <Info label={t("mon.host")} value={s.hostname} />
              <Info label={t("mon.uptime")} value={fmtUptime(m.uptime_sec)} />
              <Info label={t("mon.boot")} value={bootTime(m.uptime_sec)} />
              <Info label={t("mon.load")} value={`${m.load1.toFixed(2)} · ${m.load5.toFixed(2)} · ${m.load15.toFixed(2)}`} />
              <Info label={t("mon.cpu")} value={s.cpu_model} wide />
              <Info label={t("mon.os")} value={s.os} />
              <Info label={t("mon.kernel")} value={s.kernel} />
              <Info label={t("mon.arch")} value={s.arch} />
              {gpus.length > 0 && (
                <Info
                  label={gpus.length > 1 ? t("mon.gpus") : t("mon.gpu")}
                  value={gpus.map((g) => g.name).join("  ·  ")}
                  wide
                />
              )}
            </dl>
          </div>
        </div>
      )}
    </section>
  )
}
