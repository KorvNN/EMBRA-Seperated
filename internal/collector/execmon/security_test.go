package execmon

import (
	"bytes"
	"encoding/binary"
	"strings"
	"testing"
)

func TestSecurityEventDecode(t *testing.T) {
	want := securityEvent{PID: 42, PPID: 7, UID: 1000, Kind: kindPtrace,
		Aux: 5, Aux2: 99, Outcome: outcomeDenied, Err: 1}
	copy(want.Comm[:], "injector")
	var raw bytes.Buffer
	if err := binary.Write(&raw, binary.LittleEndian, want); err != nil {
		t.Fatal(err)
	}
	if raw.Len() != 48 {
		t.Fatalf("security_event ABI boyutu = %d, beklenen 48", raw.Len())
	}
	var got securityEvent
	if err := binary.Read(bytes.NewReader(raw.Bytes()), binary.LittleEndian, &got); err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Fatalf("decode farkı: got=%+v want=%+v", got, want)
	}
}

// toSecurityEvent, builder'ların ötesinde routing + Fields enjeksiyonunu
// (outcome/errno/uid) ve kimlik alanlarını yapar; bunlar builder testlerinde yok.
func TestToSecurityEventRoutingAndFields(t *testing.T) {
	se := securityEvent{PID: 1234, PPID: 1, UID: 1000, Kind: kindBPF,
		Aux: 5, Outcome: outcomeDenied, Err: 1}
	copy(se.Comm[:], "loader")
	ev := toSecurityEvent(&se, "efe")
	if ev == nil {
		t.Fatal("bpf güvenlik olayı nil döndü")
	}
	if ev.Type != "bpf" {
		t.Errorf("event type = %q, beklenen bpf", ev.Type)
	}
	if ev.PID != 1234 || ev.Comm != "loader" || ev.User != "efe" {
		t.Errorf("kimlik alanları yanlış: pid=%d comm=%q user=%q", ev.PID, ev.Comm, ev.User)
	}
	if ev.Fields["outcome"] != "denied" || ev.Fields["errno"] != "1" || ev.Fields["uid"] != "1000" {
		t.Errorf("outcome/errno/uid alanları yanlış: %+v", ev.Fields)
	}
	// denied bpf floor'u: high → bir kademe iner ama medium'un altına düşmez.
	if ev.Severity != "medium" {
		t.Errorf("denied bpf severity = %q, beklenen medium (floor)", ev.Severity)
	}
	// Bilinmeyen kind (ör. mount sec_events'te değil) nil dönmeli.
	other := securityEvent{Kind: kindMount}
	if toSecurityEvent(&other, "efe") != nil {
		t.Error("kapsam dışı kind için nil beklenir")
	}
}

func TestOutcomeMapping(t *testing.T) {
	cases := []struct {
		ret  int64
		want uint8
	}{
		{0, outcomeSuccess},
		{-1, outcomeDenied},  // EPERM
		{-13, outcomeDenied}, // EACCES
		{-22, outcomeFailed}, // EINVAL
	}
	for _, tc := range cases {
		if got := outcomeForReturn(tc.ret); got != tc.want {
			t.Errorf("ret %d outcome=%d, beklenen %d", tc.ret, got, tc.want)
		}
	}
}

func TestSecuritySeverityPolicy(t *testing.T) {
	tests := []struct {
		name        string
		kind        uint32
		outcome     uint8
		errno       int32
		want        string
		messagePart string
	}{
		{"ptrace success", kindPtrace, outcomeSuccess, 0, "critical", ""},
		{"ptrace denied", kindPtrace, outcomeDenied, 1, "high", "reddedildi"},
		{"ptrace failed", kindPtrace, outcomeFailed, 22, "low", "başarısız"},
		{"setid success", kindSetID, outcomeSuccess, 0, "critical", ""},
		{"setid denied", kindSetID, outcomeDenied, 1, "high", "reddedildi"},
		{"setid failed", kindSetID, outcomeFailed, 22, "low", "başarısız"},
		{"module success", kindModule, outcomeSuccess, 0, "high", ""},
		{"module denied", kindModule, outcomeDenied, 13, "medium", "reddedildi"},
		{"module failed", kindModule, outcomeFailed, 22, "low", "başarısız"},
		{"bpf success", kindBPF, outcomeSuccess, 0, "high", ""},
		{"bpf denied", kindBPF, outcomeDenied, 1, "medium", "reddedildi"},
		{"bpf failed", kindBPF, outcomeFailed, 22, "low", "başarısız"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			se := &securityEvent{PID: 10, PPID: 1, UID: 1000, Kind: tc.kind,
				Aux: 0, Aux2: 2, Outcome: tc.outcome, Err: tc.errno}
			if tc.kind == kindPtrace {
				se.Aux = 5 // POKEDATA: başarı severity'si critical
			}
			ev := toSecurityEvent(se, "user")
			if ev == nil || ev.Severity != tc.want {
				t.Fatalf("severity=%v, beklenen %s", ev, tc.want)
			}
			if tc.messagePart != "" && !strings.Contains(ev.Message, tc.messagePart) {
				t.Errorf("mesaj %q, %q içermiyor", ev.Message, tc.messagePart)
			}
		})
	}
}
