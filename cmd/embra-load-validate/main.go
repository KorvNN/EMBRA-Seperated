// Command embra-load-validate generates a bounded process-exec burst and
// reconciles independent child PIDs with EMBRA's timeline and health counters.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const maxBurst = 4000

type counters struct {
	DroppedDeliveries uint64 `json:"dropped_deliveries"`
	ReadErrors        uint64 `json:"read_errors"`
	DecodeErrors      uint64 `json:"decode_errors"`
	RingbufDrops      uint64 `json:"ringbuf_drops"`
}

type probeStatus struct {
	Name     string `json:"name"`
	Attached bool   `json:"attached"`
	Err      string `json:"err,omitempty"`
}

type healthReport struct {
	Status            string `json:"status"`
	DroppedDeliveries uint64 `json:"dropped_deliveries"`
	ReadErrors        uint64 `json:"read_errors"`
	DecodeErrors      uint64 `json:"decode_errors"`
	RingbufDrops      uint64 `json:"ringbuf_drops"`
	Telemetry         struct {
		CounterResets uint64 `json:"counter_resets"`
	} `json:"telemetry"`
	Probes struct {
		Manifest []probeStatus `json:"manifest"`
	} `json:"probes"`
}

func (h healthReport) Counters() counters {
	return counters{
		DroppedDeliveries: h.DroppedDeliveries,
		ReadErrors:        h.ReadErrors,
		DecodeErrors:      h.DecodeErrors,
		RingbufDrops:      h.RingbufDrops,
	}
}

type embraEvent struct {
	PID    uint32            `json:"pid"`
	Binary string            `json:"binary"`
	Fields map[string]string `json:"fields"`
}

type burstResult struct {
	PID int
	Err error
}

type report struct {
	Version             int          `json:"version"`
	Generated           time.Time    `json:"generated_at"`
	API                 string       `json:"api"`
	Binary              string       `json:"binary"`
	Requested           int          `json:"requested"`
	Concurrency         int          `json:"concurrency"`
	Started             int          `json:"started"`
	CommandFailures     int          `json:"command_failures"`
	Matched             int          `json:"matched"`
	VerifiedFingerprint int          `json:"verified_fingerprint"`
	MissingPIDs         []int        `json:"missing_pids"`
	SampledEvents       int          `json:"sampled_events"`
	SampleTruncated     bool         `json:"sample_truncated"`
	TelemetryDelta      counters     `json:"telemetry_delta"`
	CounterRegression   bool         `json:"counter_regression"`
	CounterResetDelta   uint64       `json:"counter_reset_delta"`
	DurationMS          int64        `json:"duration_ms"`
	ExecsPerSecond      float64      `json:"execs_per_second"`
	Passed              bool         `json:"passed"`
	HealthBefore        healthReport `json:"health_before"`
	HealthAfter         healthReport `json:"health_after"`
}

func main() {
	apiBase := flag.String("api", "http://127.0.0.1:8080", "EMBRA API base URL")
	count := flag.Int("count", 500, "üretilecek process exec sayısı (1..4000)")
	concurrency := flag.Int("concurrency", 16, "eşzamanlı child sayısı")
	timeout := flag.Duration("timeout", 10*time.Second, "timeline eşleşme bekleme süresi")
	output := flag.String("output", "", "opsiyonel JSON rapor yolu")
	flag.Parse()

	if *count < 1 || *count > maxBurst || *concurrency < 1 || *concurrency > *count {
		fmt.Fprintf(os.Stderr, "count 1..%d, concurrency 1..count olmalı\n", maxBurst)
		os.Exit(2)
	}
	base, err := validateAPIBase(*apiBase)
	if err != nil {
		fmt.Fprintln(os.Stderr, "api:", err)
		os.Exit(2)
	}
	truePath, err := exec.LookPath("true")
	if err != nil {
		fmt.Fprintln(os.Stderr, "true binary:", err)
		os.Exit(2)
	}
	truePath, _ = filepath.Abs(truePath)
	client := &http.Client{Timeout: 5 * time.Second}
	before, err := fetchHealth(client, base)
	if err != nil {
		fmt.Fprintln(os.Stderr, "EMBRA health:", err)
		os.Exit(2)
	}
	if reason := probeUnavailable(before.Probes.Manifest, "sched_process_exec"); reason != "" {
		fmt.Fprintln(os.Stderr, reason)
		os.Exit(2)
	}

	since := time.Now().Add(-time.Second)
	startedAt := time.Now()
	burst := runBurst(truePath, *count, *concurrency)
	expected := make(map[int]struct{}, len(burst))
	commandFailures := 0
	for _, result := range burst {
		if result.PID > 0 {
			expected[result.PID] = struct{}{}
		}
		if result.Err != nil {
			commandFailures++
		}
	}

	deadline := time.Now().Add(*timeout)
	var events []embraEvent
	var matched, verified int
	var missing []int
	for {
		events, err = fetchExecEvents(client, base, since)
		if err != nil {
			fmt.Fprintln(os.Stderr, "event sorgusu:", err)
			os.Exit(2)
		}
		matched, verified, missing = reconcile(expected, events)
		if matched == len(expected) || time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	after, err := fetchHealth(client, base)
	if err != nil {
		fmt.Fprintln(os.Stderr, "EMBRA health after:", err)
		os.Exit(2)
	}
	delta, regression := counterDelta(before.Counters(), after.Counters())
	resetDelta, resetRegression := uintDelta(before.Telemetry.CounterResets, after.Telemetry.CounterResets)
	elapsed := time.Since(startedAt)
	r := report{
		Version: 1, Generated: time.Now(), API: base, Binary: truePath,
		Requested: *count, Concurrency: *concurrency, Started: len(expected),
		CommandFailures: commandFailures, Matched: matched, VerifiedFingerprint: verified,
		MissingPIDs: missing, SampledEvents: len(events), SampleTruncated: len(events) >= 5000,
		TelemetryDelta: delta, CounterRegression: regression || resetRegression,
		CounterResetDelta: resetDelta, DurationMS: elapsed.Milliseconds(),
		HealthBefore: before, HealthAfter: after,
	}
	if elapsed > 0 {
		r.ExecsPerSecond = float64(r.Started) / elapsed.Seconds()
	}
	r.Passed = r.Started == r.Requested && r.CommandFailures == 0 &&
		r.Matched == r.Started && r.VerifiedFingerprint == r.Started &&
		r.HealthBefore.Status == "ok" && r.HealthAfter.Status == "ok" &&
		!r.SampleTruncated && !r.CounterRegression && r.CounterResetDelta == 0 &&
		!hasLoss(r.TelemetryDelta)

	encoded, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "rapor:", err)
		os.Exit(2)
	}
	if *output != "" {
		if err := os.MkdirAll(filepath.Dir(*output), 0o750); err != nil {
			fmt.Fprintln(os.Stderr, "rapor dizini:", err)
			os.Exit(2)
		}
		if err := os.WriteFile(*output, append(encoded, '\n'), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "rapor yazma:", err)
			os.Exit(2)
		}
	}
	fmt.Println(string(encoded))
	if !r.Passed {
		os.Exit(1)
	}
}

func runBurst(binary string, count, concurrency int) []burstResult {
	jobs := make(chan struct{})
	results := make(chan burstResult, count)
	var wg sync.WaitGroup
	for range concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range jobs {
				cmd := exec.Command(binary)
				if err := cmd.Start(); err != nil {
					results <- burstResult{Err: err}
					continue
				}
				pid := cmd.Process.Pid
				results <- burstResult{PID: pid, Err: cmd.Wait()}
			}
		}()
	}
	go func() {
		for range count {
			jobs <- struct{}{}
		}
		close(jobs)
		wg.Wait()
		close(results)
	}()
	out := make([]burstResult, 0, count)
	for result := range results {
		out = append(out, result)
	}
	return out
}

func fetchHealth(client *http.Client, apiBase string) (healthReport, error) {
	var health healthReport
	resp, err := client.Get(apiBase + "/api/health")
	if err != nil {
		return health, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return health, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&health)
	return health, err
}

func fetchExecEvents(client *http.Client, apiBase string, since time.Time) ([]embraEvent, error) {
	endpoint, err := url.Parse(apiBase + "/api/events")
	if err != nil {
		return nil, err
	}
	q := endpoint.Query()
	q.Set("type", "process_exec")
	q.Set("since", since.UTC().Format(time.RFC3339))
	q.Set("limit", "5000")
	endpoint.RawQuery = q.Encode()
	resp, err := client.Get(endpoint.String())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var events []embraEvent
	err = json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(&events)
	return events, err
}

func reconcile(expected map[int]struct{}, events []embraEvent) (matched, verified int, missing []int) {
	seen := make(map[int]embraEvent, len(expected))
	for _, ev := range events {
		pid := int(ev.PID)
		if _, ok := expected[pid]; ok {
			seen[pid] = ev
		}
	}
	for pid := range expected {
		ev, ok := seen[pid]
		if !ok {
			missing = append(missing, pid)
			continue
		}
		matched++
		if ev.Fields["fp_verification"] == "verified" && strings.TrimSpace(ev.Fields["fp"]) != "" && ev.Fields["fp"] != "unknown" {
			verified++
		}
	}
	sort.Ints(missing)
	return matched, verified, missing
}

func probeUnavailable(manifest []probeStatus, name string) string {
	if len(manifest) == 0 {
		return "health probe manifesti sunmuyor"
	}
	for _, probe := range manifest {
		if probe.Name != name {
			continue
		}
		if probe.Attached {
			return ""
		}
		if probe.Err != "" {
			return fmt.Sprintf("probe bağlı değil: %s (%s)", name, probe.Err)
		}
		return "probe bağlı değil: " + name
	}
	return "probe manifestinde yok: " + name
}

func counterDelta(before, after counters) (counters, bool) {
	d := counters{}
	reset := false
	d.DroppedDeliveries, reset = uintDeltaWith(before.DroppedDeliveries, after.DroppedDeliveries, reset)
	d.ReadErrors, reset = uintDeltaWith(before.ReadErrors, after.ReadErrors, reset)
	d.DecodeErrors, reset = uintDeltaWith(before.DecodeErrors, after.DecodeErrors, reset)
	d.RingbufDrops, reset = uintDeltaWith(before.RingbufDrops, after.RingbufDrops, reset)
	return d, reset
}

func uintDelta(before, after uint64) (uint64, bool) {
	return uintDeltaWith(before, after, false)
}

func uintDeltaWith(before, after uint64, reset bool) (uint64, bool) {
	if after < before {
		return 0, true
	}
	return after - before, reset
}

func hasLoss(value counters) bool {
	return value != (counters{})
}

func validateAPIBase(value string) (string, error) {
	u, err := url.Parse(strings.TrimRight(value, "/"))
	if err != nil {
		return "", err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", errors.New("scheme http veya https olmalı")
	}
	if u.Host == "" {
		return "", errors.New("host boş olamaz")
	}
	if _, err := strconv.Atoi(u.Port()); u.Port() != "" && err != nil {
		return "", errors.New("port geçersiz")
	}
	return strings.TrimRight(value, "/"), nil
}
