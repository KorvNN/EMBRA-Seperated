#!/bin/sh
# Normal iş yükünde EMBRA alarm dağılımını ölçer.
# Kullanım: ./scripts/fp-observe.sh [saniye]

set -eu

API_BASE=${EMBRA_API:-http://127.0.0.1:8080}
DURATION=${1:-300}

case "$DURATION" in
	''|*[!0-9]*)
		echo "süre pozitif tam sayı olmalı" >&2
		exit 1
		;;
	0)
		echo "süre pozitif tam sayı olmalı" >&2
		exit 1
		;;
esac

for cmd in curl jq date sleep; do
	if ! command -v "$cmd" >/dev/null 2>&1; then
		echo "eksik komut: $cmd" >&2
		exit 1
	fi
done

if ! curl -fsS --max-time 3 "$API_BASE/api/health" >/dev/null; then
	echo "EMBRA API erişilemiyor: $API_BASE" >&2
	exit 2
fi

SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "EMBRA FP gözlemi başladı: ${DURATION}s (since=$SINCE)" >&2
sleep "$DURATION"

EVENTS=$(curl -fsS --max-time 15 \
	"$API_BASE/api/events?type=alert&since=$SINCE&limit=5000")

printf '%s' "$EVENTS" | jq --arg since "$SINCE" --argjson duration "$DURATION" '
  def source: (.fields.rule_source // (if .fields.rule_id then "sigma" else "unknown" end));
  def simulation:
    (.fields.rule_id // "") as $id
    | [
        "a2d9e2f3-0f43-4c7a-bcd9-9acfc0d723aa",
        "6419afd1-3742-47a5-a7e6-b50386cd15f8",
        "cf610c15-ed71-46e1-bdf8-2bd1a99de6c4",
        "880973f3-9708-491c-a77b-2a35a1921158"
      ]
    | index($id) != null;
  def actionable: (.severity == "medium" or .severity == "high" or .severity == "critical");
  {
    since: $since,
    duration_seconds: $duration,
    total_alerts: length,
    simulation_alerts: (map(select(simulation)) | length),
    observed_alerts: (map(select(simulation | not)) | length),
    actionable_observed_alerts: (map(select((simulation | not) and actionable)) | length),
    by_severity: (
      map(select(simulation | not))
      | group_by(.severity // "unknown")
      | map({severity: (.[0].severity // "unknown"), count: length})
      | sort_by(-.count)
    ),
    by_source: (group_by(source) | map({source: (.[0] | source), count: length}) | sort_by(-.count)),
    top_rules: (
      group_by(.fields.rule_id // .fields.correlation // .message // "unknown")
      | map({
          key: (.[0].fields.rule_id // .[0].fields.correlation // .[0].message // "unknown"),
          source: (.[0] | source),
          count: length,
          severity: .[0].severity
        })
      | sort_by(-.count)
      | .[:20]
    ),
    baseline: (
      map(select(source == "baseline"))
      | group_by(.comm // .binary // "unknown")
      | map({process: (.[0].comm // .[0].binary // "unknown"), count: length,
             reasons: (map(.message) | unique)})
      | sort_by(-.count)
    )
  }
'
