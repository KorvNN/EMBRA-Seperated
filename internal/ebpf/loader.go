// internal/ebpf/loader.go
package ebpf

import (
	"fmt"

	cebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

var removeMemlock = rlimit.RemoveMemlock

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -I../../bpf" -target native SyscallCounter ../../bpf/syscall_counter.c

func LoadAndAttach() (*SyscallCounterObjects, []link.Link, error) {
	if err := removeMemlock(); err != nil {
		return nil, nil, fmt.Errorf("memlock sınırı kaldırılamadı: %w", err)
	}

	objs := SyscallCounterObjects{}
	if err := LoadSyscallCounterObjects(&objs, nil); err != nil {
		return nil, nil, err
	}

	var links []link.Link

	// 1. Syscall sayacı (mevcut)
	lCount, err := link.Tracepoint("raw_syscalls", "sys_enter", objs.CountSyscalls, nil)
	if err != nil {
		objs.Close()
		return nil, nil, err
	}
	links = append(links, lCount)

	// 2. connect() yakalayıcı (netmon için)
	lConnect, err := link.Tracepoint("syscalls", "sys_enter_connect", objs.TpConnect, nil)
	if err != nil {
		closeAll(links, &objs)
		return nil, nil, err
	}
	links = append(links, lConnect)

	// 3. Process exec/exit yakalayıcılar (execmon için)
	lExec, err := link.Tracepoint("sched", "sched_process_exec", objs.TpExec, nil)
	if err != nil {
		closeAll(links, &objs)
		return nil, nil, err
	}
	links = append(links, lExec)

	lExit, err := link.Tracepoint("sched", "sched_process_exit", objs.TpExit, nil)
	if err != nil {
		closeAll(links, &objs)
		return nil, nil, err
	}
	links = append(links, lExit)

	// 4. Hassas dosya erişimi yakalayıcı (openat, izleme listesi)
	lOpen, err := link.Tracepoint("syscalls", "sys_enter_openat", objs.TpOpenat, nil)
	if err != nil {
		closeAll(links, &objs)
		return nil, nil, err
	}
	links = append(links, lOpen)

	// 5. Güvenlik açısından ilginç syscall'lar. Bazı tracepoint'ler
	// çekirdek yapılandırmasına göre olmayabilir (ör. modül desteği
	// kapalıysa); bunları ölümcül saymayız, atlarız.
	secTPs := []struct {
		group, name string
		prog        *cebpf.Program
	}{
		{"syscalls", "sys_enter_ptrace", objs.TpPtrace},
		{"syscalls", "sys_enter_setuid", objs.TpSetuid},
		{"syscalls", "sys_enter_setreuid", objs.TpSetreuid},
		{"syscalls", "sys_enter_setresuid", objs.TpSetresuid},
		{"syscalls", "sys_enter_init_module", objs.TpInitModule},
		{"syscalls", "sys_enter_finit_module", objs.TpFinitModule},
		{"syscalls", "sys_enter_delete_module", objs.TpDeleteModule},
		{"syscalls", "sys_enter_memfd_create", objs.TpMemfd},
		{"syscalls", "sys_enter_bpf", objs.TpBpf},
		{"syscalls", "sys_enter_setgid", objs.TpSetgid},
		{"syscalls", "sys_enter_setregid", objs.TpSetregid},
		{"syscalls", "sys_enter_setresgid", objs.TpSetresgid},
		{"syscalls", "sys_enter_mount", objs.TpMount},
		{"syscalls", "sys_enter_umount", objs.TpUmount},
		{"syscalls", "sys_enter_unshare", objs.TpUnshare},
		{"syscalls", "sys_enter_setns", objs.TpSetns},
		{"syscalls", "sys_enter_socket", objs.TpSocket},
		{"syscalls", "sys_enter_unlinkat", objs.TpUnlinkat},
		{"syscalls", "sys_enter_unlink", objs.TpUnlink},
		{"syscalls", "sys_enter_renameat2", objs.TpRenameat2},
		{"syscalls", "sys_enter_rename", objs.TpRename},
	}
	for _, tp := range secTPs {
		l, err := link.Tracepoint(tp.group, tp.name, tp.prog, nil)
		if err != nil {
			// Opsiyonel; bu makinede bu tracepoint yoksa sessizce geç.
			continue
		}
		links = append(links, l)
	}

	return &objs, links, nil
}

func closeAll(links []link.Link, objs *SyscallCounterObjects) {
	for _, l := range links {
		l.Close()
	}
	objs.Close()
}
