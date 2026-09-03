package execmon

import (
	"testing"

	"embra/internal/event"
	"embra/internal/score"
)

func TestSecurityBuildersMatchNormativeScoreTable(t *testing.T) {
	type mapping struct {
		name, class, qualifier string
		ctx                    score.Context
		build                  func(outcome uint8) *event.Event
	}
	security := func(uid, kind, aux, aux2 uint32, path string, outcome uint8) *securityEvent {
		se := &securityEvent{UID: uid, Kind: kind, Aux: aux, Aux2: aux2, Outcome: outcome}
		copy(se.Filename[:], path)
		return se
	}
	mappings := []mapping{
		{"ptrace/write", score.ClassPtrace, "write", score.Context{}, func(o uint8) *event.Event {
			return ptraceEvent(security(1000, kindPtrace, 5, 42, "", o))
		}},
		{"ptrace/attach", score.ClassPtrace, "attach", score.Context{}, func(o uint8) *event.Event {
			return ptraceEvent(security(1000, kindPtrace, 16, 42, "", o))
		}},
		{"setid/to_root", score.ClassSetID, "to_root", score.Context{}, func(o uint8) *event.Event {
			return setidEvent(security(1000, kindSetID, 0, 0, "", o))
		}},
		{"setid/reassert", score.ClassSetID, "reassert", score.Context{}, func(o uint8) *event.Event {
			return setidEvent(security(0, kindSetID, 0, 0, "", o))
		}},
		{"setid/drop", score.ClassSetID, "drop", score.Context{}, func(o uint8) *event.Event {
			return setidEvent(security(0, kindSetID, 1000, 0, "", o))
		}},
		{"setid/other", score.ClassSetID, "other", score.Context{}, func(o uint8) *event.Event {
			return setidEvent(security(1000, kindSetID, 1001, 0, "", o))
		}},
		{"setgid/to_root", score.ClassSetGID, "to_root", score.Context{}, func(o uint8) *event.Event {
			return setgidEvent(security(1000, kindSetGID, 0, 0, "", o))
		}},
		{"setgid/reassert", score.ClassSetGID, "reassert", score.Context{}, func(o uint8) *event.Event {
			return setgidEvent(security(0, kindSetGID, 0, 0, "", o))
		}},
		{"setgid/other", score.ClassSetGID, "other", score.Context{}, func(o uint8) *event.Event {
			return setgidEvent(security(1000, kindSetGID, 1001, 0, "", o))
		}},
		{"kmod/load", score.ClassKmod, "load", score.Context{}, func(o uint8) *event.Event {
			return moduleEvent(security(0, kindModule, 1, 0, "", o), "")
		}},
		{"kmod/delete", score.ClassKmod, "delete", score.Context{}, func(o uint8) *event.Event {
			return moduleEvent(security(0, kindModule, 2, 0, "", o), "")
		}},
		{"bpf/prog_load", score.ClassBPF, "prog_load", score.Context{}, func(o uint8) *event.Event {
			return bpfEvent(security(0, kindBPF, 0, 0, "", o))
		}},
		{"mount/sandbox", score.ClassMount, "sandbox", score.Context{}, func(o uint8) *event.Event {
			return mountEvent(security(0, kindMount, 0, 0, "", o), "/run/credentials/x")
		}},
		{"mount/other", score.ClassMount, "other", score.Context{}, func(o uint8) *event.Event {
			return mountEvent(security(0, kindMount, 0, 0, "", o), "/etc/x")
		}},
		{"namespace/newuser", score.ClassNamespace, "newuser", score.Context{}, func(o uint8) *event.Event {
			return nsEvent(security(1000, kindNS, 0x10000000, 0, "", o))
		}},
		{"namespace/other", score.ClassNamespace, "other", score.Context{}, func(o uint8) *event.Event {
			return nsEvent(security(1000, kindNS, 0x40000000, 0, "", o))
		}},
		{"rawsock/sock_raw", score.ClassRawSock, "sock_raw", score.Context{}, func(o uint8) *event.Event {
			return rawsockEvent(security(1000, kindRawSock, 2, 0, "", o))
		}},
		{"rawsock/af_packet", score.ClassRawSock, "af_packet", score.Context{}, func(o uint8) *event.Event {
			return rawsockEvent(security(1000, kindRawSock, 17, 0, "", o))
		}},
		{"unlink/unlink", score.ClassUnlink, "unlink", score.Context{}, func(o uint8) *event.Event {
			return unlinkEvent(security(0, kindUnlink, 0, 0, "", o), "/var/log/auth.log")
		}},
		{"unlink/rename", score.ClassUnlink, "rename", score.Context{}, func(o uint8) *event.Event {
			return unlinkEvent(security(0, kindUnlink, 1, 0, "", o), "/var/log/auth.log")
		}},
		{"memfd/-", score.ClassMemfd, "-", score.Context{}, func(o uint8) *event.Event {
			return memfdEvent(security(1000, kindMemfd, 0, 0, "", o), "payload")
		}},
		{"file_open/critical", score.ClassFileOpen, "/etc/shadow", score.Context{FileSeverity: score.Critical}, func(o uint8) *event.Event {
			return openEvent(security(1000, kindOpen, oRdonly, 0, "", o), "/etc/shadow")
		}},
		{"file_open/high", score.ClassFileOpen, "/etc/sudoers", score.Context{FileSeverity: score.High}, func(o uint8) *event.Event {
			return openEvent(security(1000, kindOpen, oRdonly, 0, "", o), "/etc/sudoers")
		}},
		{"file_open/medium", score.ClassFileOpen, "/etc/ssh/", score.Context{FileSeverity: score.Medium}, func(o uint8) *event.Event {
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
				policy, ok := score.ClassifyBase(mapping.class, mapping.qualifier, mapping.ctx, outcomeName(outcome))
				if !ok {
					t.Fatal("beklenen score politikası yok")
				}
				want, _ := score.Apply(policy, score.NoveltyDisabled)
				if ev.Severity != string(want) {
					t.Fatalf("collector=%q score=%q", ev.Severity, want)
				}
			})
		}
	}
}
