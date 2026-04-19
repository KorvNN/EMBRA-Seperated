// internal/ebpf/loader.go
package ebpf

import (
	"log"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/rlimit"
)

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -I../../bpf" -target native SyscallCounter ../../bpf/syscall_counter.c

func LoadAndAttach() (*SyscallCounterObjects, []link.Link, error) {
	if err := rlimit.RemoveMemlock(); err != nil {
		log.Fatal("Memlock kaldırılamadı:", err)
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

	return &objs, links, nil
}

func closeAll(links []link.Link, objs *SyscallCounterObjects) {
	for _, l := range links {
		l.Close()
	}
	objs.Close()
}
