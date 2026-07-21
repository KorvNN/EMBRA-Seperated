// internal/ebpf/loader.go
package ebpf

import (
	"fmt"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

var removeMemlock = rlimit.RemoveMemlock

// ReadRingbufDrops, process/security ve connection yollarında çekirdekte tutulan
// ring buffer/pending kayıplarını okur. Okuma başarısızsa güvenle sıfır döner.
func ReadRingbufDrops(objs *SyscallCounterObjects) (proc, conn uint64) {
	if objs == nil || objs.RingbufDrops == nil {
		return 0, 0
	}
	var index uint32
	if err := objs.RingbufDrops.Lookup(index, &proc); err != nil {
		proc = 0
	}
	index = 1
	if err := objs.RingbufDrops.Lookup(index, &conn); err != nil {
		conn = 0
	}
	// Health API'sini bozmadan sec_events rezervasyon ve pending update
	// kayıplarını process tarafının toplamına dahil et.
	for _, index = range []uint32{2, 3} {
		var security uint64
		if err := objs.RingbufDrops.Lookup(index, &security); err == nil {
			proc += security
		}
	}
	return proc, conn
}

// ProbeStatus, bir tracepoint'in yükleme anındaki attach sonucudur.
type ProbeStatus struct {
	Group    string `json:"group"`
	Name     string `json:"name"`
	Required bool   `json:"required"`
	Attached bool   `json:"attached"`
	Err      string `json:"err,omitempty"`
}

type probeSpec struct {
	group, name string
	required    bool
	prog        *cebpf.Program
}

// buildProbeManifest, kernel'e dokunmadan probe tanımları ile attach
// sonuçlarını birleştirir. Sonucu olmayan probe henüz denenmemiş sayılır.
func buildProbeManifest(specs []probeSpec, results []error) []ProbeStatus {
	manifest := make([]ProbeStatus, len(specs))
	for i, spec := range specs {
		status := ProbeStatus{Group: spec.group, Name: spec.name, Required: spec.required}
		if i < len(results) {
			status.Attached = results[i] == nil
			if results[i] != nil {
				status.Err = results[i].Error()
			}
		}
		manifest[i] = status
	}
	return manifest
}

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -I../../bpf" -target native SyscallCounter ../../bpf/syscall_counter.c

func LoadAndAttach() (*SyscallCounterObjects, []link.Link, []ProbeStatus, error) {
	if err := removeMemlock(); err != nil {
		return nil, nil, nil, fmt.Errorf("memlock sınırı kaldırılamadı: %w", err)
	}

	objs := SyscallCounterObjects{}
	if err := LoadSyscallCounterObjects(&objs, nil); err != nil {
		return nil, nil, nil, err
	}

	var links []link.Link

	// Güvenlik açısından ilginç syscall'lar. Bazı tracepoint'ler
	// çekirdek yapılandırmasına göre olmayabilir (ör. modül desteği
	// kapalıysa); bunları ölümcül saymayız ama manifestte gösteririz.
	probes := []probeSpec{
		{"raw_syscalls", "sys_enter", true, objs.CountSyscalls},
		{"syscalls", "sys_enter_connect", true, objs.TpConnect},
		{"sched", "sched_process_exec", true, objs.TpExec},
		{"sched", "sched_process_exit", true, objs.TpExit},
		{"syscalls", "sys_enter_openat", true, objs.TpOpenat},
		{"syscalls", "sys_enter_ptrace", false, objs.TpPtrace},
		{"syscalls", "sys_exit_ptrace", false, objs.TpExitPtrace},
		{"syscalls", "sys_enter_setuid", false, objs.TpSetuid},
		{"syscalls", "sys_exit_setuid", false, objs.TpExitSetuid},
		{"syscalls", "sys_enter_setreuid", false, objs.TpSetreuid},
		{"syscalls", "sys_exit_setreuid", false, objs.TpExitSetreuid},
		{"syscalls", "sys_enter_setresuid", false, objs.TpSetresuid},
		{"syscalls", "sys_exit_setresuid", false, objs.TpExitSetresuid},
		{"syscalls", "sys_enter_init_module", false, objs.TpInitModule},
		{"syscalls", "sys_exit_init_module", false, objs.TpExitInitModule},
		{"syscalls", "sys_enter_finit_module", false, objs.TpFinitModule},
		{"syscalls", "sys_exit_finit_module", false, objs.TpExitFinitModule},
		{"syscalls", "sys_enter_delete_module", false, objs.TpDeleteModule},
		{"syscalls", "sys_exit_delete_module", false, objs.TpExitDeleteModule},
		{"syscalls", "sys_enter_memfd_create", false, objs.TpMemfd},
		{"syscalls", "sys_enter_bpf", false, objs.TpBpf},
		{"syscalls", "sys_exit_bpf", false, objs.TpExitBpf},
		{"syscalls", "sys_enter_setgid", false, objs.TpSetgid},
		{"syscalls", "sys_exit_setgid", false, objs.TpExitSetgid},
		{"syscalls", "sys_enter_setregid", false, objs.TpSetregid},
		{"syscalls", "sys_exit_setregid", false, objs.TpExitSetregid},
		{"syscalls", "sys_enter_setresgid", false, objs.TpSetresgid},
		{"syscalls", "sys_exit_setresgid", false, objs.TpExitSetresgid},
		{"syscalls", "sys_enter_mount", false, objs.TpMount},
		{"syscalls", "sys_enter_umount", false, objs.TpUmount},
		{"syscalls", "sys_enter_unshare", false, objs.TpUnshare},
		{"syscalls", "sys_enter_setns", false, objs.TpSetns},
		{"syscalls", "sys_enter_socket", false, objs.TpSocket},
		{"syscalls", "sys_enter_unlinkat", false, objs.TpUnlinkat},
		{"syscalls", "sys_enter_unlink", false, objs.TpUnlink},
		{"syscalls", "sys_enter_renameat2", false, objs.TpRenameat2},
		{"syscalls", "sys_enter_rename", false, objs.TpRename},
	}
	results := make([]error, 0, len(probes))
	for _, tp := range probes {
		l, err := link.Tracepoint(tp.group, tp.name, tp.prog, nil)
		results = append(results, err)
		if err != nil {
			if tp.required {
				manifest := buildProbeManifest(probes, results)
				closeAll(links, &objs)
				return nil, nil, manifest, err
			}
			continue
		}
		links = append(links, l)
	}

	return &objs, links, buildProbeManifest(probes, results), nil
}

func closeAll(links []link.Link, objs *SyscallCounterObjects) {
	for _, l := range links {
		l.Close()
	}
	objs.Close()
}
