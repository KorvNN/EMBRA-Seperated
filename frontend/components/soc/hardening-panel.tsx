"use client"

import { ShieldCheck, RefreshCw, Loader2 } from "lucide-react"
import { cn } from "@/lib/utils"
import { sevBadgeStyle, type HardeningReport, type Severity } from "@/lib/api"
import { useI18n } from "@/lib/i18n"

const sshStatusSev: Record<string, Severity> = {
  ok: "low",
  warning: "medium",
  critical: "critical",
}

function Badge({ sev, children }: { sev: Severity; children: React.ReactNode }) {
  return (
    <span className="rounded-full px-2 py-0.5 text-[10px] font-semibold tracking-wide" style={sevBadgeStyle[sev]}>
      {children}
    </span>
  )
}

function SummaryCard({ num, label, bad }: { num: number; label: string; bad?: boolean }) {
  return (
    <div className="glass min-w-28 rounded-2xl border border-border px-4 py-3">
      <p
        className="font-mono text-2xl font-bold"
        style={{ color: bad ? "var(--danger)" : "var(--blueberry-skin)" }}
      >
        {num}
      </p>
      <p className="text-[11px] text-muted-foreground">{label}</p>
    </div>
  )
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return (
    <h3 className="mt-5 border-b border-border pb-1.5 text-sm font-semibold text-foreground">
      {children}
    </h3>
  )
}

const th = "px-2.5 py-2 font-medium"
const td = "px-2.5 py-2"

export function HardeningPanel({
  report,
  scanning,
  onRescan,
}: {
  report: HardeningReport | null
  scanning: boolean
  onRescan: () => void
}) {
  const { t } = useI18n()
  const pending = !report || !report.generated_at || report.generated_at.startsWith("0001")
  const s = report?.summary

  return (
    <section className="flex min-h-0 flex-1 flex-col rounded-2xl border border-border bg-card p-4">
      <div className="mb-3 flex items-center gap-2">
        <ShieldCheck className="size-4 text-primary" aria-hidden />
        <h2 className="text-sm font-semibold text-foreground">{t("hard.title")}</h2>
        <button
          type="button"
          onClick={onRescan}
          disabled={scanning}
          className={cn(
            "ml-auto inline-flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs font-semibold transition-all",
            "bg-primary text-primary-foreground shadow-[0_0_20px_rgba(194,65,12,0.25)]",
            "hover:brightness-105 disabled:cursor-not-allowed disabled:opacity-80",
          )}
        >
          {scanning ? (
            <Loader2 className="size-3.5 animate-spin" aria-hidden />
          ) : (
            <RefreshCw className="size-3.5" aria-hidden />
          )}
          {scanning ? t("hard.scanning") : t("hard.rescan")}
        </button>
      </div>

      {pending ? (
        <p className="py-6 text-sm text-muted-foreground">
          {scanning ? t("hard.scanningLong") : t("hard.firstScan")}
        </p>
      ) : (
        <div className="min-h-0 flex-1 overflow-y-auto scrollbar-thin pr-1">
          <div className="flex flex-wrap gap-3">
            <SummaryCard num={s?.suid_total ?? 0} label={t("hard.suidTotal")} />
            <SummaryCard num={s?.suid_suspicious ?? 0} label={t("hard.suidSusp")} bad={!!s?.suid_suspicious} />
            <SummaryCard num={s?.ssh_issues ?? 0} label={t("hard.sshIssues")} bad={!!s?.ssh_issues} />
            <SummaryCard num={s?.exposed_ports ?? 0} label={t("hard.exposed")} bad={!!s?.exposed_ports} />
          </div>
          <p className="mt-2 text-[11px] text-muted-foreground">
            {t("hard.lastScan")} {new Date(report!.generated_at).toLocaleString()}
          </p>
          {report!.errors && report!.errors.length > 0 && (
            <p className="mt-1 text-[11px]" style={{ color: "var(--mango)" }}>
              {t("hard.warnings")} {report!.errors.join("; ")}
            </p>
          )}

          <SectionTitle>{t("hard.sshTitle")}</SectionTitle>
          {report!.ssh?.exists && report!.ssh.findings?.length ? (
            <table className="mt-2 w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border text-muted-foreground">
                  <th className={th}>{t("hard.setting")}</th>
                  <th className={th}>{t("hard.value")}</th>
                  <th className={th}>{t("common.status")}</th>
                  <th className={th}>{t("hard.advice")}</th>
                </tr>
              </thead>
              <tbody>
                {report!.ssh.findings.map((f, i) => (
                  <tr key={i} className="border-b border-border/60">
                    <td className={cn(td, "font-mono text-foreground")}>{f.key}</td>
                    <td className={td}>
                      <code className="rounded bg-background/60 px-1.5 py-0.5 font-mono text-foreground">
                        {f.value}
                      </code>
                    </td>
                    <td className={td}>
                      <Badge sev={sshStatusSev[f.status] ?? "low"}>{f.status.toUpperCase()}</Badge>
                    </td>
                    <td className={cn(td, "text-muted-foreground")}>{f.recommendation || "—"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="mt-2 text-xs text-muted-foreground">
              {report!.ssh && !report!.ssh.exists
                ? t("hard.noSshd")
                : t("hard.noSshFindings")}
            </p>
          )}

          <SectionTitle>{t("hard.portsTitle")}</SectionTitle>
          {report!.open_ports?.length ? (
            <table className="mt-2 w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border text-muted-foreground">
                  <th className={th}>Proto</th>
                  <th className={th}>{t("hard.addr")}</th>
                  <th className={th}>Port</th>
                  <th className={th}>{t("common.process")}</th>
                  <th className={th}>{t("common.status")}</th>
                </tr>
              </thead>
              <tbody>
                {report!.open_ports.map((p, i) => (
                  <tr key={i} className={cn("border-b border-border/60", p.exposed && "bg-destructive/10")}>
                    <td className={cn(td, "font-mono text-muted-foreground")}>{p.proto}</td>
                    <td className={td}>
                      <code className="rounded bg-background/60 px-1.5 py-0.5 font-mono text-foreground">
                        {p.local_addr}
                      </code>
                    </td>
                    <td className={cn(td, "font-mono text-foreground/90")}>{p.port}</td>
                    <td className={cn(td, "font-mono text-foreground")}>{p.process}</td>
                    <td className={td}>
                      {p.exposed ? (
                        <span className="font-semibold text-destructive">{t("hard.exposedTag")}</span>
                      ) : (
                        <span style={{ color: "var(--blueberry-skin)" }}>{t("hard.localTag")}</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p className="mt-2 text-xs text-muted-foreground">{t("hard.noPorts")}</p>
          )}

          <SectionTitle>{t("hard.suidTitle")}</SectionTitle>
          {report!.suid_sgid?.length ? (
            <table className="mt-2 w-full border-collapse text-left text-xs">
              <thead>
                <tr className="border-b border-border text-muted-foreground">
                  <th className={th}>{t("hard.path")}</th>
                  <th className={th}>{t("hard.mode")}</th>
                  <th className={th}>{t("hard.owner")}</th>
                  <th className={th}>{t("hard.type")}</th>
                  <th className={th}>{t("common.status")}</th>
                </tr>
              </thead>
              <tbody>
                {[...report!.suid_sgid]
                  .sort((a, b) => (b.suspicious ? 1 : 0) - (a.suspicious ? 1 : 0))
                  .map((f, i) => (
                    <tr key={i} className={cn("border-b border-border/60", f.suspicious && "bg-destructive/10")}>
                      <td className={td}>
                        <code className="break-all rounded bg-background/60 px-1.5 py-0.5 font-mono text-foreground">
                          {f.path}
                        </code>
                      </td>
                      <td className={cn(td, "font-mono text-muted-foreground")}>{f.mode}</td>
                      <td className={cn(td, "font-mono text-foreground/90")}>{f.owner}</td>
                      <td className={cn(td, "text-muted-foreground")}>
                        {f.suid ? "SUID" : ""}
                        {f.suid && f.sgid ? " + " : ""}
                        {f.sgid ? "SGID" : ""}
                      </td>
                      <td className={td}>
                        {f.suspicious ? (
                          <Badge sev="medium">{t("hard.review")}</Badge>
                        ) : (
                          <span style={{ color: "var(--blueberry-skin)" }}>{t("hard.known")}</span>
                        )}
                      </td>
                    </tr>
                  ))}
              </tbody>
            </table>
          ) : (
            <p className="mt-2 text-xs text-muted-foreground">SUID/SGID dosyası bulunamadı.</p>
          )}
        </div>
      )}
    </section>
  )
}
