// bpf/syscall_counter.c
#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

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

// ---------- Process yaşam döngüsü (exec/exit) izleme ----------
//
// Kendi collector'ımızın çekirdeği: her exec'te binary'nin tam yolu ve
// ebeveyn PID'i, her exit'te süreç kimliği userspace'e gönderilir.
// Go tarafındaki execmon.procEvent ile birebir aynı düzende olmalı.

#define FILENAME_LEN 256

#define PROC_EVENT_EXEC 0
#define PROC_EVENT_EXIT 1

struct embra_proc_event {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 kind; // PROC_EVENT_EXEC | PROC_EVENT_EXIT
    char  comm[TASK_COMM_LEN];
    char  filename[FILENAME_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} proc_events SEC(".maps");

// current_ppid, mevcut task'ın gerçek ebeveyninin TGID'sini CO-RE ile okur.
static __always_inline __u32 current_ppid(void)
{
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 ppid = 0;
    BPF_CORE_READ_INTO(&ppid, task, real_parent, tgid);
    return ppid;
}

SEC("tracepoint/sched/sched_process_exec")
int tp_exec(struct trace_event_raw_sched_process_exec *ctx)
{
    struct embra_proc_event *ev = bpf_ringbuf_reserve(&proc_events, sizeof(*ev), 0);
    if (!ev)
        return 0;

    ev->pid  = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->ppid = current_ppid();
    ev->uid  = (__u32)bpf_get_current_uid_gid();
    ev->kind = PROC_EVENT_EXEC;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));

    // filename, tracepoint kaydının değişken-uzunluk bölümünde durur;
    // __data_loc'un düşük 16 biti kayıt başına göre offset'tir.
    unsigned int off = ctx->__data_loc_filename & 0xFFFF;
    bpf_probe_read_kernel_str(ev->filename, sizeof(ev->filename), (void *)ctx + off);

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int tp_exit(struct trace_event_raw_sched_process_template *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();

    // Yalnız ana thread'in çıkışı süreç çıkışıdır (tid == tgid);
    // thread çıkışlarını raporlamak gürültü olur.
    if ((__u32)id != (__u32)(id >> 32))
        return 0;

    struct embra_proc_event *ev = bpf_ringbuf_reserve(&proc_events, sizeof(*ev), 0);
    if (!ev)
        return 0;

    ev->pid  = (__u32)(id >> 32);
    ev->ppid = current_ppid();
    ev->uid  = (__u32)bpf_get_current_uid_gid();
    ev->kind = PROC_EVENT_EXIT;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    ev->filename[0] = 0;

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

char LICENSE[] SEC("license") = "GPL";
