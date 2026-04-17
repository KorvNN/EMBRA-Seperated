// internal/collector/syscall_names.go
package collector

import "fmt"

var SyscallNames = map[uint32]string{
	0: "read", 1: "write", 2: "open", 3: "close", 4: "stat", 5: "fstat",
	7: "poll", 9: "mmap", 10: "mprotect", 11: "munmap", 12: "brk",
	13: "rt_sigaction", 14: "rt_sigprocmask", 16: "ioctl", 21: "access",
	22: "pipe", 23: "select", 24: "sched_yield", 39: "getpid",
	41: "socket", 42: "connect", 43: "accept", 44: "sendto",
	45: "recvfrom", 54: "setsockopt", 59: "execve", 61: "wait4",
	62: "kill", 72: "fcntl", 78: "getdents", 232: "epoll_wait",
	233: "epoll_ctl", 257: "openat", 281: "epoll_create1",
}

func getSyscallName(id uint32) string {
	if name, ok := SyscallNames[id]; ok {
		return name
	}
	return fmt.Sprintf("sys_%d", id)
}
