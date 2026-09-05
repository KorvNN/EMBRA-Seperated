package execmon

import (
	"testing"

	"embra/internal/event"
	"embra/internal/severity"
)

func TestSecurityBuildersMatchNormativeSeverityTable(t *testing.T) {
	type mapping struct {
		name, class, qualifier string
		ctx                    severity.Context
		build                  func(outcome uint8) *event.Event
	}
	security := func(uid, kind, aux, aux2 uint32, path string, outcome uint8) *securityEvent {
		se := &securityEvent{UID: uid, Kind: kind, Aux: aux, Aux2: aux2, Outcome: outcome}
		copy(se.Filename[:], path)
		return se
	}
	mappings := []mapping{
		{"ptrace/write", severity.ClassPtrace, "write", severity.Context{}, func(o uint8) *event.Event {
			return ptraceEvent(security(1000, kindPtrace, 5, 42, "", o))
		}},
		{"ptrace/attach", severity.ClassPtrace, "attach", severity.Context{}, func(o uint8) *event.Event {
			return ptraceEvent(security(1000, kindPtrace, 16, 42, "", o))
		}},
		{"setid/to_root", severity.ClassSetID, "to_root", severity.Context{}, func(o uint8) *event.Event {
			return setidEvent(security(1000, kindSetID, 0, 0, "", o))
		}},
		{"setid/reassert", severity.ClassSetID, "reassert", severity.Context{}, func(o uint8) *event.Event {
			return setidEvent(security(0, kindSetID, 0, 0, "", o))
		}},
		{"setid/drop", severity.ClassSetID, "drop", severity.Context{}, func(o uint8) *event.Event {
			return setidEvent(security(0, kindSetID, 1000, 0, "", o))
		}},
		{"setid/other", severity.ClassSetID, "other", severity.Context{}, func(o uint8) *event.Event {
			return setidEvent(security(1000, kindSetID, 1001, 0, "", o))
		}},
		{"setgid/to_root", severity.ClassSetGID, "to_root", severity.Context{}, func(o uint8) *event.Event {
			return setgidEvent(security(1000, kindSetGID, 0, 0, "", o))
		}},
		{"setgid/reassert", severity.ClassSetGID, "reassert", severity.Context{}, func(o uint8) *event.Event {
			return setgidEvent(security(0, kindSetGID, 0, 0, "", o))
		}},
		{"setgid/other", severity.ClassSetGID, "other", severity.Context{}, func(o uint8) *event.Event {
			return setgidEvent(security(1000, kindSetGID, 1001, 0, "", o))
		}},
		{"kmod/load", severity.ClassKmod, "load", severity.Context{}, func(o uint8) *event.Event {
			return moduleEvent(security(0, kindModule, 1, 0, "", o), "")
		}},
		{"kmod/delete", severity.ClassKmod, "delete", severity.Context{}, func(o uint8) *event.Event {
			return moduleEvent(security(0, kindModule, 2, 0, "", o), "")
		}},
		{"bpf/prog_load", severity.ClassBPF, "prog_load", severity.Context{}, func(o uint8) *event.Event {
			return bpfEvent(security(0, kindBPF, 0, 0, "", o))
		}},
		{"mount/sandbox", severity.ClassMount, "sandbox", severity.Context{}, func(o uint8) *event.Event {
			return mountEvent(security(0, kindMount, 0, 0, "", o), "/run/credentials/x")
		}},
		{"mount/other", severity.ClassMount, "other", severity.Context{}, func(o uint8) *event.Event {
			return mountEvent(security(0, kindMount, 0, 0, "", o), "/etc/x")
		}},
		{"namespace/newuser", severity.ClassNamespace, "newuser", severity.Context{}, func(o uint8) *event.Event {
			return nsEvent(security(1000, kindNS, 0x10000000, 0, "", o))
		}},
		{"namespace/other", severity.ClassNamespace, "other", severity.Context{}, func(o uint8) *event.Event {
			return nsEvent(security(1000, kindNS, 0x40000000, 0, "", o))
		}},
		{"rawsock/sock_raw", severity.ClassRawSock, "sock_raw", severity.Context{}, func(o uint8) *event.Event {
			return rawsockEvent(security(1000, kindRawSock, 2, 0, "", o))
		}},
		{"rawsock/af_packet", severity.ClassRawSock, "af_packet", severity.Context{}, func(o uint8) *event.Event {
			return rawsockEvent(security(1000, kindRawSock, 17, 0, "", o))
		}},
		{"unlink/unlink", severity.ClassUnlink, "unlink", severity.Context{}, func(o uint8) *event.Event {
			return unlinkEvent(security(0, kindUnlink, 0, 0, "", o), "/var/log/auth.log")
		}},
		{"unlink/rename", severity.ClassUnlink, "rename", severity.Context{}, func(o uint8) *event.Event {
			return unlinkEvent(security(0, kindUnlink, 1, 0, "", o), "/var/log/auth.log")
		}},
		{"memfd/-", severity.ClassMemfd, "-", severity.Context{}, func(o uint8) *event.Event {
			return memfdEvent(security(1000, kindMemfd, 0, 0, "", o), "payload")
		}},
		{"file_open/critical", severity.ClassFileOpen, "/etc/shadow", severity.Context{FileSeverity: severity.Critical}, func(o uint8) *event.Event {
			return openEvent(security(1000, kindOpen, oRdonly, 0, "", o), "/etc/shadow")
		}},
		{"file_open/high", severity.ClassFileOpen, "/etc/sudoers", severity.Context{FileSeverity: severity.High}, func(o uint8) *event.Event {
			return openEvent(security(1000, kindOpen, oRdonly, 0, "", o), "/etc/sudoers")
		}},
		{"file_open/medium", severity.ClassFileOpen, "/etc/ssh/", severity.Context{FileSeverity: severity.Medium}, func(o uint8) *event.Event {
			return openEvent(security(1000, kindOpen, oRdonly, 0, "", o), "/etc/ssh/sshd_config")
		}},
	}
	outcomes := []uint8{outcomeSuccess, outcomeDenied, outcomeFailed}
	for _, mapping := range mappings {
		for _, outcome := range outcomes {
			t.Run(mapping.name+"/"+outcomeName(outcome), func(t *testing.T) {
				ev := mapping.build(outcome)
				if ev == nil {
					t.Fatal("builder nil event döndürdü")
				}
				want, ok := severity.Classify(mapping.class, mapping.qualifier, mapping.ctx, outcomeName(outcome))
				if !ok {
					t.Fatal("beklenen severity politikası yok")
				}
				if ev.Severity != string(want) {
					t.Fatalf("collector=%q severity=%q", ev.Severity, want)
				}
			})
		}
	}
}
