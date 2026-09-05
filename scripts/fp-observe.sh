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

for cmd in curl jq date sleep mktemp; do
	if ! command -v "$cmd" >/dev/null 2>&1; then
		echo "eksik komut: $cmd" >&2
		exit 1
	fi
done

HEALTH_BEFORE=$(mktemp)
HEALTH_AFTER=$(mktemp)
EVENTS_FILE=$(mktemp)
ALERTS_FILE=$(mktemp)
trap 'rm -f "$HEALTH_BEFORE" "$HEALTH_AFTER" "$EVENTS_FILE" "$ALERTS_FILE"' EXIT HUP INT TERM

if ! curl -fsS --max-time 3 "$API_BASE/api/health" -o "$HEALTH_BEFORE"; then
	echo "EMBRA API erişilemiyor: $API_BASE" >&2
	exit 2
fi

SINCE=$(date -u +%Y-%m-%dT%H:%M:%SZ)
echo "EMBRA FP gözlemi başladı: ${DURATION}s (since=$SINCE)" >&2
REMAINING=$DURATION
while [ "$REMAINING" -gt 0 ]; do
	STEP=30
	if [ "$REMAINING" -lt "$STEP" ]; then
		STEP=$REMAINING
	fi
	sleep "$STEP"
	REMAINING=$((REMAINING - STEP))
	if [ "$REMAINING" -gt 0 ]; then
		echo "EMBRA FP/soak gözlemi sürüyor: ${REMAINING}s kaldı" >&2
	fi
done

curl -fsS --max-time 20 \
	"$API_BASE/api/events?since=$SINCE&limit=5000" -o "$EVENTS_FILE"
curl -fsS --max-time 20 \
	"$API_BASE/api/events?type=alert&since=$SINCE&limit=5000" -o "$ALERTS_FILE"
curl -fsS --max-time 5 "$API_BASE/api/health" -o "$HEALTH_AFTER"

jq -n \
  --slurpfile events "$EVENTS_FILE" \
  --slurpfile alerts "$ALERTS_FILE" \
  --slurpfile before "$HEALTH_BEFORE" \
  --slurpfile after "$HEALTH_AFTER" \
  --arg since "$SINCE" \
  --argjson duration "$DURATION" '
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
  def counter($obj; $key): ($obj[$key] // 0);
  def delta($first; $last; $key):
    (counter($last; $key) - counter($first; $key)) as $d
    | if $d >= 0 then $d else 0 end;
  def regressed($first; $last; $key): counter($last; $key) < counter($first; $key);
  def rate($count; $seconds):
    if $seconds > 0 then (($count * 10000 / $seconds) | round / 10000) else 0 end;
  def hostday($count; $seconds):
    if $seconds > 0 then (($count * 8640000 / $seconds) | round / 100) else 0 end;

  ($events[0] // []) as $all
  | ($alerts[0] // []) as $alarms
  | ($before[0] // {}) as $start
  | ($after[0] // {}) as $finish
  | {
    since: $since,
    duration_seconds: $duration,
    sampled_events: ($all | length),
    event_sample_truncated: (($all | length) >= 5000),
    events_per_second: rate(($all | length); $duration),
    total_alerts: ($alarms | length),
    alert_sample_truncated: (($alarms | length) >= 5000),
    simulation_alerts: ($alarms | map(select(simulation)) | length),
    observed_alerts: ($alarms | map(select(simulation | not)) | length),
    actionable_observed_alerts: ($alarms | map(select((simulation | not) and actionable)) | length),
    actionable_alerts_per_host_day: hostday(
      ($alarms | map(select((simulation | not) and actionable)) | length); $duration
    ),
    telemetry: {
      clean: (
        ["dropped_deliveries", "read_errors", "decode_errors", "ringbuf_drops"]
        | all(delta($start; $finish; .) == 0 and (regressed($start; $finish; .) | not))
        and delta(($start.telemetry // {}); ($finish.telemetry // {}); "counter_resets") == 0
      ),
      before_status: ($start.status // "unknown"),
      after_status: ($finish.status // "unknown"),
      delta: {
        dropped_deliveries: delta($start; $finish; "dropped_deliveries"),
        read_errors: delta($start; $finish; "read_errors"),
        decode_errors: delta($start; $finish; "decode_errors"),
        ringbuf_drops: delta($start; $finish; "ringbuf_drops"),
        counter_resets: delta(($start.telemetry // {}); ($finish.telemetry // {}); "counter_resets")
      },
      counter_regression: (
        ["dropped_deliveries", "read_errors", "decode_errors", "ringbuf_drops"]
        | any(regressed($start; $finish; .))
      ),
      probes: ($finish.probes // {})
    },
    fingerprint_delta: {
      total: delta(($start.fingerprint // {}); ($finish.fingerprint // {}); "total"),
      verified: delta(($start.fingerprint // {}); ($finish.fingerprint // {}); "verified"),
      mismatch: delta(($start.fingerprint // {}); ($finish.fingerprint // {}); "mismatch"),
      unverifiable: delta(($start.fingerprint // {}); ($finish.fingerprint // {}); "unverifiable"),
      unknown: delta(($start.fingerprint // {}); ($finish.fingerprint // {}); "unknown"),
      evictions: delta(($start.fingerprint // {}); ($finish.fingerprint // {}); "evictions")
    },
    by_severity: (
      $alarms | map(select(simulation | not))
      | group_by(.severity // "unknown")
      | map({severity: (.[0].severity // "unknown"), count: length})
      | sort_by(-.count)
    ),
    by_source: ($alarms | group_by(source) | map({source: (.[0] | source), count: length}) | sort_by(-.count)),
    top_rules: (
      $alarms | group_by(.fields.rule_id // .fields.correlation // .message // "unknown")
      | map({
          key: (.[0].fields.rule_id // .[0].fields.correlation // .[0].message // "unknown"),
          source: (.[0] | source),
          count: length,
          severity: .[0].severity
        })
      | sort_by(-.count)
      | .[:20]
    )
  }
'

if ! jq -e -n \
  --slurpfile events "$EVENTS_FILE" \
  --slurpfile alerts "$ALERTS_FILE" \
  --slurpfile before "$HEALTH_BEFORE" \
  --slurpfile after "$HEALTH_AFTER" '
  def value($obj; $key): ($obj[$key] // 0);
  def stable($first; $last; $key): value($last; $key) == value($first; $key);
  ($before[0] // {}) as $start
  | ($after[0] // {}) as $finish
  | (($events[0] // []) | length) < 5000
    and (($alerts[0] // []) | length) < 5000
    and (["dropped_deliveries", "read_errors", "decode_errors", "ringbuf_drops"]
      | all(stable($start; $finish; .)))
    and value(($start.telemetry // {}); "counter_resets") == value(($finish.telemetry // {}); "counter_resets")
' >/dev/null; then
	echo "Soak penceresi geçersiz: telemetri kaybı/reset'i veya 5000 kayıt truncation'ı görüldü." >&2
	exit 1
fi
