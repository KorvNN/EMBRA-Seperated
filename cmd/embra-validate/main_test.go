package main

import (
	"errors"
	"syscall"
	"testing"
)

func TestOutcomeForError(t *testing.T) {
	tests := []struct {
		name    string
		err     error
		outcome string
		errno   int
	}{
		{"success", nil, "success", 0},
		{"eperm", syscall.EPERM, "denied", int(syscall.EPERM)},
		{"eacces", syscall.EACCES, "denied", int(syscall.EACCES)},
		{"enoent", syscall.ENOENT, "failed", int(syscall.ENOENT)},
		{"opaque", errors.New("x"), "failed", 0},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			outcome, errno := outcomeForError(tc.err)
			if outcome != tc.outcome || errno != tc.errno {
				t.Fatalf("got %s/%d, want %s/%d", outcome, errno, tc.outcome, tc.errno)
			}
		})
	}
}

func TestEventMatchesGroundTruth(t *testing.T) {
	truth := groundTruth{PID: 42, EventType: "namespace", Qualifier: "newuser", Operation: "unshare", Outcome: "denied", Errno: 1}
	ev := &embraEvent{PID: 42, Type: "namespace", Fields: map[string]string{
		"score_qualifier": "newuser", "op": "unshare", "outcome": "denied", "errno": "1",
		"fp": "1:2:3@4", "fp_verification": "verified",
	}}
	if ok, reason := eventMatches(truth, ev); !ok {
		t.Fatalf("eşleşmesi gereken event reddedildi: %s", reason)
	}
	ev.Fields["outcome"] = "success"
	if ok, _ := eventMatches(truth, ev); ok {
		t.Fatal("ground truth'tan farklı outcome kabul edildi")
	}
}

func TestValidateAPIBase(t *testing.T) {
	if err := validateAPIBase("http://127.0.0.1:8080"); err != nil {
		t.Fatal(err)
	}
	for _, value := range []string{"127.0.0.1:8080", "file:///tmp/socket", "http://"} {
		if err := validateAPIBase(value); err == nil {
			t.Fatalf("geçersiz API kabul edildi: %q", value)
		}
	}
}
