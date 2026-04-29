"use client"

import { KeyRound, TriangleAlert } from "lucide-react"
import { useI18n } from "@/lib/i18n"

// Topbar, lacivert sidebar ile birlikte beyaz içerik alanını saran koyu
// "çerçeve"nin parçası — renkleri tema token'ları yerine sidebar'ın koyu
// paletinden gelir (açık temada da lacivert kalır).
export function Topbar({
  title,
  backendOk,
  token,
  onToken,
}: {
  title: string
  backendOk: boolean
  token: string
  onToken: (v: string) => void
}) {
  const { t } = useI18n()
  return (
    <header className="flex items-center gap-4 border-b border-[#2c437e] bg-[#1c2d5a] px-4 py-3 lg:px-6">
      <div className="flex min-w-0 items-center gap-2">
        <h1 className="truncate text-base font-semibold text-[#e1e8f5] lg:text-lg">{title}</h1>
        {!backendOk && (
          <span className="inline-flex items-center gap-1.5 rounded-full border border-[#ff6b6b]/40 bg-[#ff6b6b]/15 px-2 py-0.5 text-[11px] font-medium text-[#ff8a8a]">
            <TriangleAlert className="size-3" aria-hidden />
            {t("topbar.backendDown")}
          </span>
        )}
      </div>

      <div
        className="ml-auto hidden items-center gap-2 rounded-lg border border-[#2c437e] bg-[#16244a] px-3 py-2 sm:flex"
        title={t("topbar.tokenTitle")}
      >
        <KeyRound className="size-4 text-[#8fa3cf]" aria-hidden />
        <input
          type="password"
          value={token}
          onChange={(e) => onToken(e.target.value)}
          placeholder={t("topbar.tokenPlaceholder")}
          className="w-28 bg-transparent font-mono text-sm text-[#e1e8f5] placeholder:font-sans placeholder:text-[#8fa3cf] focus:outline-none lg:w-36"
          aria-label={t("topbar.tokenPlaceholder")}
          autoComplete="off"
        />
      </div>
    </header>
  )
}
