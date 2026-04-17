// bpf/syscall_counter.c
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

struct event_key {
    __u32 pid;
    __u32 syscall_id;
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 10240);
    __type(key, struct event_key);
    __type(value, __u64);
} syscall_count_map SEC(".maps");

#define TASK_COMM_LEN 16

// Her connect() olayında userspace'e gönderilen kayıt.
// Go tarafındaki netmon.connEvent struct'ı ile birebir aynı düzende olmalı.
struct conn_event {
    __u32 pid;
    __u32 dst_ip;   // network byte order (big-endian)
    __u16 dst_port; // host byte order
    __u16 pad;
    char  comm[TASK_COMM_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 256 * 1024);
} conn_events SEC(".maps");

SEC("tracepoint/raw_syscalls/sys_enter")
int count_syscalls(struct trace_event_raw_sys_enter *ctx)
{
    struct event_key key = {};
    __u64 *count;

    key.pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    key.syscall_id = (__u32)ctx->id;

    // Klasik ve en güvenli okuma/yazma yöntemi
    count = bpf_map_lookup_elem(&syscall_count_map, &key);
    if (count) {
        __sync_fetch_and_add(count, 1);
    } else {
        __u64 initial_val = 1;
        bpf_map_update_elem(&syscall_count_map, &key, &initial_val, BPF_ANY);
    }
    return 0;
}

// connect() çağrılarını yakala, IPv4 hedeflerini ring buffer'a yaz.
SEC("tracepoint/syscalls/sys_enter_connect")
int tp_connect(struct trace_event_raw_sys_enter *ctx)
{
    struct sockaddr_in sa = {};
    void *addr_ptr = (void *)ctx->args[1];

    if (bpf_probe_read_user(&sa, sizeof(sa), addr_ptr) != 0)
        return 0;

    // Sadece IPv4 (AF_INET = 2)
    if (sa.sin_family != 2)
        return 0;

    struct conn_event *ev = bpf_ringbuf_reserve(&conn_events, sizeof(*ev), 0);
    if (!ev)
        return 0;

    ev->pid      = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->dst_ip   = sa.sin_addr.s_addr;
    ev->dst_port = __builtin_bswap16(sa.sin_port);
    ev->pad      = 0;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
