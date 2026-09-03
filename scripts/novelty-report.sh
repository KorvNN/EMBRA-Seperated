#!/bin/sh
# Shadow scoring etkisini gözlemler: sınıf bazında gerçek severity ile gölge
# severity arasındaki kademe farkını, fp mismatch oranını ve store sağlığını verir.
# Kullanım: ./scripts/novelty-report.sh [saniye]

set -eu

API_BASE=${EMBRA_API:-http://127.0.0.1:8080}
DURATION=${1:-300}

case "$DURATION" in
	''|*[!0-9]*|0)
		echo "süre pozitif tam sayı olmalı" >&2
		exit 1
		;;
esac

for cmd in curl jq date sleep mktemp; do
	if ! command -v "$cmd" >/dev/null 2>&1; then
		echo "eksik komut: $cmd" >&2
		exit 1
	fi
done

if ! curl -fsS --max-time 3 "$API_BASE/api/health" >/dev/null; then
	echo "EMBRA API erişilemiyor: $API_BASE" >&2
	exit 2
fi

EVENTS_FILE=$(mktemp)
HEALTH_FILE=$(mktemp)
trap 'rm -f "$EVENTS_FILE" "$HEALTH_FILE"' EXIT HUP INT TERM

SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "EMBRA novelty shadow gözlemi başladı: ${DURATION}s (since=$SINCE)" >&2
REMAINING=$DURATION
while [ "$REMAINING" -gt 0 ]; do
	STEP=30
	if [ "$REMAINING" -lt "$STEP" ]; then
		STEP=$REMAINING
	fi
	sleep "$STEP"
	REMAINING=$((REMAINING - STEP))
	if [ "$REMAINING" -gt 0 ]; then
		echo "EMBRA novelty gözlemi sürüyor: ${REMAINING}s kaldı" >&2
	fi
done

curl -fsS --max-time 20 \
	"$API_BASE/api/events?since=$SINCE&limit=5000" \
	-o "$EVENTS_FILE"
curl -fsS --max-time 5 "$API_BASE/api/health" -o "$HEALTH_FILE"

jq -n \
	--slurpfile events "$EVENTS_FILE" \
	--slurpfile health "$HEALTH_FILE" \
	--arg since "$SINCE" \
	--argjson duration "$DURATION" '
  def rank:
    if . == "info" then 0
    elif . == "low" then 1
    elif . == "medium" then 2
    elif . == "high" then 3
    elif . == "critical" then 4
    else null end;
  def scored:
    select(.fields.shadow_severity != null and
           (((.fields.legacy_severity // .severity) | rank) != null) and
           ((.fields.shadow_severity | rank) != null));
  def legacy: (.fields.legacy_severity // .severity);
  def move: ((.fields.shadow_severity | rank) - (legacy | rank));
  def pct($part; $total):
    if $total > 0 then (($part * 10000 / $total) | round / 100) else 0 end;

  $events[0] as $all
  | ($all | map(scored)) as $scored
  | ($health[0]) as $health
  | ($health.fingerprint // {}) as $fp
  | {
      since: $since,
      duration_seconds: $duration,
      scoring: ($health.scoring // {requested: "shadow", effective: "shadow", state: "shadow"}),
      sampled_events: ($all | length),
      scored_events: ($scored | length),
      severity_impact: {
        unchanged: ($scored | map(select(move == 0)) | length),
        would_increase: ($scored | map(select(move > 0)) | length),
        would_decrease: ($scored | map(select(move < 0)) | length)
      },
      by_class: (
        $scored
        | group_by(.type)
        | map(
            . as $rows
            | {
                class: .[0].type,
                events: length,
                novelty: (
                  group_by(.fields.novelty // "unknown")
                  | map({state: (.[0].fields.novelty // "unknown"), count: length})
                  | sort_by(-.count)
                ),
                moves: (
                  group_by(move)
                  | map({steps: (.[0] | move), count: length})
                  | sort_by(.steps)
                ),
                transitions: (
                  group_by((legacy // "unknown") + " -> " + (.fields.shadow_severity // "unknown"))
                  | map({
                      from: (.[0] | legacy // "unknown"),
                      to: (.[0].fields.shadow_severity // "unknown"),
                      count: length
                    })
                  | sort_by(-.count)
                )
              }
          )
        | sort_by(-.events)
      ),
      fingerprint: {
        total: ($fp.total // 0),
        verified: ($fp.verified // 0),
        mismatch: ($fp.mismatch // 0),
        mismatch_percent: pct(($fp.mismatch // 0); ($fp.total // 0)),
        unverifiable: ($fp.unverifiable // 0),
        unknown: ($fp.unknown // 0),
        evictions: ($fp.evictions // 0)
      },
      novelty_store: ($health.novelty // {
        status: ($health.novelty_store // "unknown")
      })
    }
'
