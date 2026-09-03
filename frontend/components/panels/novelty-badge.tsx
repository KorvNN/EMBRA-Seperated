import { type NoveltyState } from "@/lib/api"
import { useI18n, type TKey } from "@/lib/i18n"

const labels: Record<NoveltyState, TKey> = {
  normal: "novelty.state.normal",
  novel: "novelty.state.novel",
  learning: "novelty.state.learning",
  unknown: "novelty.state.unknown",
  disabled: "novelty.state.disabled",
  error: "novelty.state.error",
}

const colors: Record<NoveltyState, { backgroundColor: string; color: string }> = {
  normal: { backgroundColor: "#dcfce7", color: "#15803d" },
  novel: { backgroundColor: "#ffedd5", color: "#c2410c" },
  learning: { backgroundColor: "#fef3c7", color: "#b45309" },
  unknown: { backgroundColor: "#e5e7eb", color: "#4b5563" },
  disabled: { backgroundColor: "#e5e7eb", color: "#4b5563" },
  error: { backgroundColor: "#fee2e2", color: "#b91c1c" },
}

function isNoveltyState(value: string | undefined): value is NoveltyState {
  return value != null && value in labels
}

export function NoveltyBadge({
  state,
  shadowSeverity,
}: {
  state?: string
  shadowSeverity?: string
}) {
  const { t } = useI18n()
  if (!isNoveltyState(state)) return null

  const shadow = shadowSeverity ? t("novelty.badgeShadow", { severity: shadowSeverity }) : undefined
  return (
    <span
      className="shrink-0 rounded px-1.5 py-0.5 text-[9px] font-semibold"
      style={colors[state]}
      title={shadow}
    >
      {t(labels[state])}
    </span>
  )
}
