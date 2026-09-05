package main

import "testing"

func TestReconcileExpectedPIDsAndFingerprints(t *testing.T) {
	expected := map[int]struct{}{10: {}, 11: {}, 12: {}}
	events := []embraEvent{
		{PID: 10, Fields: map[string]string{"fp": "1:2:3@4", "fp_verification": "verified"}},
		{PID: 11, Fields: map[string]string{"fp": "unknown", "fp_verification": "unknown"}},
		{PID: 99, Fields: map[string]string{"fp": "x", "fp_verification": "verified"}},
	}
	matched, verified, missing := reconcile(expected, events)
	if matched != 2 || verified != 1 || len(missing) != 1 || missing[0] != 12 {
		t.Fatalf("reconcile yanlış: matched=%d verified=%d missing=%v", matched, verified, missing)
	}
}

func TestCounterDeltaDetectsLossAndRegression(t *testing.T) {
	before := counters{DroppedDeliveries: 5, ReadErrors: 3}
	after := counters{DroppedDeliveries: 7, ReadErrors: 1, RingbufDrops: 4}
	delta, reset := counterDelta(before, after)
	if !reset || delta.DroppedDeliveries != 2 || delta.ReadErrors != 0 || delta.RingbufDrops != 4 || !hasLoss(delta) {
		t.Fatalf("counter delta yanlış: delta=%+v reset=%v", delta, reset)
	}
}

func TestProbeUnavailable(t *testing.T) {
	manifest := []probeStatus{{Name: "sched_process_exec", Attached: true}}
	if reason := probeUnavailable(manifest, "sched_process_exec"); reason != "" {
		t.Fatalf("bağlı probe reddedildi: %s", reason)
	}
	manifest[0] = probeStatus{Name: "sched_process_exec", Err: "yok"}
	if reason := probeUnavailable(manifest, "sched_process_exec"); reason != "probe bağlı değil: sched_process_exec (yok)" {
		t.Fatalf("eksik probe nedeni yanlış: %q", reason)
	}
}

func TestValidateAPIBase(t *testing.T) {
	if _, err := validateAPIBase("http://127.0.0.1:8080/"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"127.0.0.1:8080", "file:///tmp/a", "http://127.0.0.1:x"} {
		if _, err := validateAPIBase(value); err == nil {
			t.Fatalf("geçersiz API kabul edildi: %q", value)
		}
	}
}
