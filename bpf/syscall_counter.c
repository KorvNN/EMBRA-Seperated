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

// Ring buffer doluyken kaybolan olayları türüne göre sayar:
// 0 = proc_events, 1 = conn_events, 2 = sec_events, 3 = pending update.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 4);
    __type(key, __u32);
    __type(value, __u64);
} ringbuf_drops SEC(".maps");

static __always_inline void note_ringbuf_drop(__u32 idx)
{
    __u64 *count = bpf_map_lookup_elem(&ringbuf_drops, &idx);
    if (count)
        __sync_fetch_and_add(count, 1);
}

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
    if (!ev) {
        note_ringbuf_drop(1);
        return 0;
    }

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

#define PROC_EVENT_EXEC    0
#define PROC_EVENT_EXIT    1
#define PROC_EVENT_OPEN    2
#define PROC_EVENT_PTRACE  3
#define PROC_EVENT_SETID   4
#define PROC_EVENT_MODULE  5
#define PROC_EVENT_MEMFD   6
#define PROC_EVENT_BPF     7  // bpf(BPF_PROG_LOAD)
#define PROC_EVENT_SETGID  8  // setgid ailesi
#define PROC_EVENT_MOUNT   9  // mount / umount
#define PROC_EVENT_NS      10 // unshare / setns (namespace)
#define PROC_EVENT_RAWSOCK 11 // socket(AF_PACKET|SOCK_RAW)
#define PROC_EVENT_UNLINK  12 // izlenen yolda unlink / rename
#define PROC_EVENT_MASSDEL 13 // kısa sürede toplu silme/rename (ransomware/wiper)

struct embra_proc_event {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    __u32 kind; // PROC_EVENT_*
    __u32 aux;  // birincil sayısal arg (OPEN: flags, EXIT: exit_code, PTRACE: request...)
    __u32 aux2; // ikincil sayısal arg (PTRACE: hedef pid, SETID: varyant...)
    char  comm[TASK_COMM_LEN];
    char  filename[FILENAME_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 512 * 1024);
} proc_events SEC(".maps");

// Güvenlik syscall'ları enter'da kimlik/argümanları saklar, exit'te sonucu
// ekleyip ayrı ABI üzerinden yayınlar. proc_event ABI'si bilinçli olarak sabit.
struct security_event {
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    char  comm[TASK_COMM_LEN];
    __u32 kind;
    __u32 aux;
    __u32 aux2;
    __u8  outcome; // 0=success, 1=denied, 2=failed
    __u8  pad[3];
    __s32 err;
    char  filename[FILENAME_LEN];
};

struct pending_security {
    __u32 kind;
    __u32 aux;
    __u32 aux2;
    __u32 pid;
    __u32 ppid;
    __u32 uid;
    char  comm[TASK_COMM_LEN];
    char  filename[FILENAME_LEN];
};

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    // Kayıt 48 bayttan 304 bayta çıktı: eski 256KB ring yaklaşık 5460 kayıt
    // tutuyordu. 2MB/304B yaklaşık 6900 kayıtla eski burst toleransını aşar.
    __uint(max_entries, 2 * 1024 * 1024);
} sec_events SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, struct pending_security);
} pending SEC(".maps");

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
    if (!ev) {
        note_ringbuf_drop(0);
        return 0;
    }

    ev->pid  = (__u32)(bpf_get_current_pid_tgid() >> 32);
    ev->ppid = current_ppid();
    ev->uid  = (__u32)bpf_get_current_uid_gid();
    ev->kind = PROC_EVENT_EXEC;
    ev->aux  = 0;
    ev->aux2 = 0;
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

    // Bir thread syscall exit'i görülmeden ölürse bekleyen kaydı bırakma.
    bpf_map_delete_elem(&pending, &id);

    // Yalnız ana thread'in çıkışı süreç çıkışıdır (tid == tgid);
    // thread çıkışlarını raporlamak gürültü olur.
    if ((__u32)id != (__u32)(id >> 32))
        return 0;

    struct embra_proc_event *ev = bpf_ringbuf_reserve(&proc_events, sizeof(*ev), 0);
    if (!ev) {
        note_ringbuf_drop(0);
        return 0;
    }

    ev->pid  = (__u32)(id >> 32);
    ev->ppid = current_ppid();
    ev->uid  = (__u32)bpf_get_current_uid_gid();
    ev->kind = PROC_EVENT_EXIT;
    ev->aux2 = 0;
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    ev->filename[0] = 0;

    // Çıkış nedeni: normal exit'te (kod << 8), sinyalle ölümde sinyal
    // numarası düşük bitlerde durur; çözümleme userspace'te yapılır.
    struct task_struct *task = (struct task_struct *)bpf_get_current_task();
    __u32 exit_code = 0;
    BPF_CORE_READ_INTO(&exit_code, task, exit_code);
    ev->aux = exit_code;

    bpf_ringbuf_submit(ev, 0);
    return 0;
}

// ---------- Hassas dosya erişimi (open/openat/openat2) izleme ----------
//
// Her open'ı raporlamak timeline'ı boğar; kernel tarafında kaba bir
// prefix filtresi uygulanır (yalnız mutlak yollar), ince eleme ve
// severity kararı userspace izleme listesinde (execmon) yapılır.

// has_prefix, s'nin ilk n baytının pfx ile eşleştiğini kontrol eder.
static __always_inline int has_prefix(const char *s, const char *pfx, int n)
{
    for (int i = 0; i < n; i++)
        if (s[i] != pfx[i])
            return 0;
    return 1;
}

// contains_ssh, "/home/<user>/.ssh/..." biçimini yakalamak için yolun
// ilk 96 baytında "/.ssh/" arar (home dizini adları kısa olduğundan yeter).
static __always_inline int contains_ssh(const char *s)
{
    for (int i = 6; i < 96; i++) {
        if (s[i] == '\0')
            return 0;
        if (s[i] == '/' && s[i + 1] == '.' && s[i + 2] == 's' &&
            s[i + 3] == 's' && s[i + 4] == 'h' && s[i + 5] == '/')
            return 1;
    }
    return 0;
}

// is_watched_path, unlink/rename için izlenen dizinleri kontrol eder.
// openat listesinden farkı: /var/log da dahildir — log dosyasını OKUMAK
// gürültüyken SİLMEK iz temizleme (anti-forensics) şüphesidir.
static __always_inline int is_watched_path(const char *p)
{
    return has_prefix(p, "/etc/", 5) ||
           has_prefix(p, "/root/", 6) ||
           has_prefix(p, "/boot/", 6) ||
           has_prefix(p, "/var/log", 8) ||
           has_prefix(p, "/var/spool/cron", 15) ||
           (has_prefix(p, "/home/", 6) && contains_ssh(p));
}

// ---------- Güvenlik açısından ilginç syscall'lar ----------
//
// ptrace, setuid ailesi, kernel modülü yükleme ve memfd_create düşük
// frekanslıdır; her biri ayrı tracepoint'e takılır (genel sayaç değil).
// Hedef syscall'ın kimliğini enter anında yakala; set*id başarısından sonra
// uid değişebileceği için exit anındaki current bilgisi kullanılmaz.
static __always_inline void stash_sec(__u32 kind, __u32 aux, __u32 aux2)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct pending_security p = {};
    p.kind = kind;
    p.aux = aux;
    p.aux2 = aux2;
    p.pid = (__u32)(id >> 32);
    p.ppid = current_ppid();
    p.uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(p.comm, sizeof(p.comm));
    if (bpf_map_update_elem(&pending, &id, &p, BPF_ANY) != 0)
        note_ringbuf_drop(3);
}

// stash_sec_path, path taşıyan sınıfların enter kaydını aynı pending ABI'sine
// yazar. Path'siz mevcut sınıflar stash_sec ile alanı sıfır bırakmayı sürdürür.
static __always_inline void stash_sec_path(__u32 kind, __u32 aux, __u32 aux2,
                                           const char *uptr)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct pending_security p = {};
    p.kind = kind;
    p.aux = aux;
    p.aux2 = aux2;
    p.pid = (__u32)(id >> 32);
    p.ppid = current_ppid();
    p.uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(p.comm, sizeof(p.comm));
    bpf_probe_read_user_str(p.filename, sizeof(p.filename), uptr);
    if (bpf_map_update_elem(&pending, &id, &p, BPF_ANY) != 0)
        note_ringbuf_drop(3);
}

// open ailesinin çekirdek tarafındaki kaba prefix filtresi değişmedi; yalnız geçen
// kayıt artık proc-ring yerine exit korelasyonu için pending'e yazılır.
static __always_inline int stash_watched_open(const char *uptr, __u32 flags)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct pending_security p = {};
    long n = bpf_probe_read_user_str(p.filename, sizeof(p.filename), uptr);
    if (n <= 1 || p.filename[0] != '/')
        return 0;
    if (!(has_prefix(p.filename, "/etc/", 5) ||
          has_prefix(p.filename, "/root/", 6) ||
          has_prefix(p.filename, "/boot/", 6) ||
          has_prefix(p.filename, "/var/spool/cron", 15) ||
          (has_prefix(p.filename, "/home/", 6) && contains_ssh(p.filename))))
        return 0;
    p.kind = PROC_EVENT_OPEN;
    p.aux = flags;
    p.pid = (__u32)(id >> 32);
    p.ppid = current_ppid();
    p.uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(p.comm, sizeof(p.comm));
    if (bpf_map_update_elem(&pending, &id, &p, BPF_ANY) != 0)
        note_ringbuf_drop(3);
    return 0;
}

// note_destructive aşağıda tanımlıdır; finish_sec yalnız başarılı yıkıcı
// syscall exit'lerinde çağırarak deneme değil gerçekleşen eylemi sayar.
static __always_inline void note_destructive(void);

static __always_inline int finish_sec(struct trace_event_raw_sys_exit *ctx)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct pending_security *found = bpf_map_lookup_elem(&pending, &id);
    if (!found)
        return 0;

    __s64 ret = ctx->ret;

    // Sayaç ring rezervasyonundan bağımsızdır: sec-ring dolu olsa da başarılı
    // yıkıcı eylem gerçekleşmiştir ve hız penceresine girmelidir.
    if (found->kind == PROC_EVENT_UNLINK && ret >= 0)
        note_destructive();
    // İzleme listesi dışındaki yıkıcı çağrılar yalnız sayaç içindir.
    if (found->kind == PROC_EVENT_UNLINK && found->filename[0] == '\0') {
        bpf_map_delete_elem(&pending, &id);
        return 0;
    }
    struct security_event *ev = bpf_ringbuf_reserve(&sec_events, sizeof(*ev), 0);
    if (!ev) {
        note_ringbuf_drop(2);
        bpf_map_delete_elem(&pending, &id);
        return 0;
    }
    ev->pid = found->pid;
    ev->ppid = found->ppid;
    ev->uid = found->uid;
    __builtin_memcpy(ev->comm, found->comm, sizeof(ev->comm));
    ev->kind = found->kind;
    ev->aux = found->aux;
    ev->aux2 = found->aux2;
    ev->outcome = ret >= 0 ? 0 : (ret == -1 || ret == -13 ? 1 : 2);
    ev->pad[0] = ev->pad[1] = ev->pad[2] = 0;
    ev->err = ret < 0 ? (__s32)(-ret) : 0;
    __builtin_memcpy(ev->filename, found->filename, sizeof(ev->filename));
    bpf_ringbuf_submit(ev, 0);
    bpf_map_delete_elem(&pending, &id);
    return 0;
}

// Yeni kapsam: open(2), openat ile aynı filtre ve outcome akışını kullanır.
SEC("tracepoint/syscalls/sys_enter_open")
int tp_open(struct trace_event_raw_sys_enter *ctx)
{
    return stash_watched_open((const char *)ctx->args[0], (__u32)ctx->args[1]);
}

// Mevcut probe dönüşümü: openat artık entry-only proc-ring olayı değildir.
SEC("tracepoint/syscalls/sys_enter_openat")
int tp_openat(struct trace_event_raw_sys_enter *ctx)
{
    return stash_watched_open((const char *)ctx->args[1], (__u32)ctx->args[2]);
}

// Yeni kapsam: openat2'nin open_how.flags alanı struct'ın ilk u64'üdür.
// Tracepoint bulunmayan <5.6 kernel'lerde loader bu çifti opsiyonel sayar.
SEC("tracepoint/syscalls/sys_enter_openat2")
int tp_openat2(struct trace_event_raw_sys_enter *ctx)
{
    __u64 flags = 0;
    if (bpf_probe_read_user(&flags, sizeof(flags), (const void *)ctx->args[2]) != 0)
        return 0;
    return stash_watched_open((const char *)ctx->args[1], (__u32)flags);
}

// ptrace: yalnız müdahaleci istekler (izleme değil, ele geçirme/yazma).
// ATTACH=16, POKETEXT=4, POKEDATA=6, POKEUSR=6? -> POKETEXT=4, POKEDATA=5,
// POKEUSR=6, SETREGS=13, SETREGSET=0x4205, SEIZE=0x4206.
SEC("tracepoint/syscalls/sys_enter_ptrace")
int tp_ptrace(struct trace_event_raw_sys_enter *ctx)
{
    long req = ctx->args[0];
    if (!(req == 4 || req == 5 || req == 6 || req == 13 ||
          req == 16 || req == 0x4205 || req == 0x4206))
        return 0;

    stash_sec(PROC_EVENT_PTRACE, (__u32)req, (__u32)ctx->args[1]);
    return 0;
}

// setuid/setreuid/setresuid: kimlik değiştirme. aux = hedef uid,
// aux2 = varyant (0/1/2) — Go tarafı mesajı bundan kurar.
SEC("tracepoint/syscalls/sys_enter_setuid")
int tp_setuid(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec(PROC_EVENT_SETID, (__u32)ctx->args[0], 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setreuid")
int tp_setreuid(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec(PROC_EVENT_SETID, (__u32)ctx->args[1], 1); // euid
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setresuid")
int tp_setresuid(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec(PROC_EVENT_SETID, (__u32)ctx->args[1], 2); // euid
    return 0;
}

// init_module / finit_module: kernel'a kod yükleme. aux=0 init, aux=1 finit.
SEC("tracepoint/syscalls/sys_enter_init_module")
int tp_init_module(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec(PROC_EVENT_MODULE, 0, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_finit_module")
int tp_finit_module(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec(PROC_EVENT_MODULE, 1, 0);
    return 0;
}

// memfd_create: dosyasız (fileless) yürütme primitifi. filename = memfd adı.
SEC("tracepoint/syscalls/sys_enter_memfd_create")
int tp_memfd(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec_path(PROC_EVENT_MEMFD, (__u32)ctx->args[1], 0,
                   (const char *)ctx->args[0]);
    return 0;
}

// bpf(): yalnız BPF_PROG_LOAD (cmd=5). Bir sürecin çekirdeğe eBPF programı
// yüklemesi izleme aracını körleştiren rootkit'lerin ilk adımıdır.
SEC("tracepoint/syscalls/sys_enter_bpf")
int tp_bpf(struct trace_event_raw_sys_enter *ctx)
{
    if (ctx->args[0] != 5) // BPF_PROG_LOAD
        return 0;
    stash_sec(PROC_EVENT_BPF, (__u32)ctx->args[0], 0);
    return 0;
}

// setgid ailesi: grup kimliği değiştirme. aux = hedef gid,
// aux2 = varyant (0/1/2) — setuid ailesinin gid karşılığı.
SEC("tracepoint/syscalls/sys_enter_setgid")
int tp_setgid(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec(PROC_EVENT_SETGID, (__u32)ctx->args[0], 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setregid")
int tp_setregid(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec(PROC_EVENT_SETGID, (__u32)ctx->args[1], 1); // egid
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setresgid")
int tp_setresgid(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec(PROC_EVENT_SETGID, (__u32)ctx->args[1], 2); // egid
    return 0;
}

// mount / umount: dosya sistemi bağlama. Container kaçışı, overlay ile
// dosya gizleme, /proc üstüne bind-mount ile süreç saklama. filename =
// hedef dizin. aux = 0 mount, 1 umount.
SEC("tracepoint/syscalls/sys_enter_mount")
int tp_mount(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec_path(PROC_EVENT_MOUNT, 0, 0, (const char *)ctx->args[1]);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_umount")
int tp_umount(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec_path(PROC_EVENT_MOUNT, 1, 0, (const char *)ctx->args[0]);
    return 0;
}

// CLONE_NEW* maskesi: yeni namespace oluşturan/katılan çağrıları ayıklar.
#define CLONE_NEW_MASK 0x7e020000

// unshare / setns: namespace manipülasyonu. Yeni user namespace = ayrıcalık
// yükseltme vektörü; yeni mnt/pid/net = sandbox veya /proc gizleme.
// aux = flag/nstype, aux2 = 0 unshare, 1 setns.
SEC("tracepoint/syscalls/sys_enter_unshare")
int tp_unshare(struct trace_event_raw_sys_enter *ctx)
{
    long flags = ctx->args[0];
    if (!(flags & CLONE_NEW_MASK)) // namespace ile ilgisiz unshare = gürültü
        return 0;
    stash_sec(PROC_EVENT_NS, (__u32)flags, 0);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_setns")
int tp_setns(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec(PROC_EVENT_NS, (__u32)ctx->args[1], 1); // nstype
    return 0;
}

// socket(): yalnız ham paket soketleri (AF_PACKET=17 veya SOCK_RAW=3).
// Bunlar trafik dinleme/enjeksiyon yeteneği verir — normal uygulamalarda
// nadirdir. aux = domain, aux2 = tip (bayraklar temizlenmiş).
SEC("tracepoint/syscalls/sys_enter_socket")
int tp_socket(struct trace_event_raw_sys_enter *ctx)
{
    long domain = ctx->args[0];
    long type   = ctx->args[1] & 0xf; // SOCK_NONBLOCK/CLOEXEC bitlerini at
    if (domain != 17 && type != 3)
        return 0;
    stash_sec(PROC_EVENT_RAWSOCK, (__u32)domain, (__u32)type);
    return 0;
}

// delete_module: modül kaldırma. Yüklemeyi (init/finit) zaten izliyoruz;
// kaldırma çoğu zaman iz silmedir. Yeni sabit ABI'de aux = 2.
SEC("tracepoint/syscalls/sys_enter_delete_module")
int tp_delete_module(struct trace_event_raw_sys_enter *ctx)
{
    stash_sec(PROC_EVENT_MODULE, 2, 0);
    return 0;
}

// Aynı thread için enter'da saklanan hedef çağrıyı exit sonucuyla tamamla.
#define SEC_EXIT(name) \
SEC("tracepoint/syscalls/sys_exit_" #name) \
int tp_exit_##name(struct trace_event_raw_sys_exit *ctx) { return finish_sec(ctx); }

SEC_EXIT(ptrace)
SEC_EXIT(setuid)
SEC_EXIT(setreuid)
SEC_EXIT(setresuid)
SEC_EXIT(setgid)
SEC_EXIT(setregid)
SEC_EXIT(setresgid)
SEC_EXIT(bpf)
SEC_EXIT(init_module)
SEC_EXIT(finit_module)
SEC_EXIT(delete_module)
// Mevcut probe dönüşümleri.
SEC_EXIT(mount)
SEC_EXIT(umount)
SEC_EXIT(unshare)
SEC_EXIT(setns)
SEC_EXIT(socket)
SEC_EXIT(memfd_create)
SEC_EXIT(unlink)
SEC_EXIT(unlinkat)
SEC_EXIT(rename)
SEC_EXIT(renameat2)
SEC_EXIT(openat)
// Yeni kapsam.
SEC_EXIT(open)
SEC_EXIT(openat2)

// ---------- Toplu dosya imhası (ransomware / wiper) sayacı ----------
//
// Ransomware/wiper'ı ele veren şey tek bir yol değil, kısa sürede YÜZLERCE
// dosyayı silmesi/yeniden adlandırmasıdır. Bu yüzden izleme listesinden
// bağımsız olarak (/home dahil TÜM yollar) her sürecin silme+rename hızını
// çekirdekte sayarız; eşik pencerede aşılınca timeline'a TEK olay basılır
// (her olayı raporlamak akışı boğardı). Pencere başına en çok bir alarm.

struct mass_op_val {
    __u64 start_ns; // pencere başlangıcı
    __u32 count;    // penceredeki silme+rename sayısı
    __u32 alerted;  // bu pencerede alarm basıldı mı (tekrar basma)
};

struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32); // pid
    __type(value, struct mass_op_val);
} mass_op_map SEC(".maps");

#define MASS_WINDOW_NS (4ULL * 1000000000ULL) // 4 saniyelik pencere
#define MASS_THRESHOLD 80                      // pencerede 80 silme/rename = fırtına

// note_destructive, BAŞARILI bir silme/rename'i sürecin hız sayacına işler;
// eşik aşıldığında (pencere başına bir kez) toplu-imha olayı yayınlar.
static __always_inline void note_destructive(void)
{
    __u32 pid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    __u64 now = bpf_ktime_get_ns();
    struct mass_op_val *v = bpf_map_lookup_elem(&mass_op_map, &pid);
    if (!v) {
        struct mass_op_val init = {.start_ns = now, .count = 1, .alerted = 0};
        bpf_map_update_elem(&mass_op_map, &pid, &init, BPF_ANY);
        return;
    }
    if (now - v->start_ns > MASS_WINDOW_NS) {
        v->start_ns = now; // pencere kapandı, sıfırla
        v->count = 1;
        v->alerted = 0;
        return;
    }
    v->count++;
    if (v->count < MASS_THRESHOLD || v->alerted)
        return;
    v->alerted = 1;

    struct embra_proc_event *ev = bpf_ringbuf_reserve(&proc_events, sizeof(*ev), 0);
    if (!ev) {
        note_ringbuf_drop(0);
        return;
    }
    ev->pid = pid;
    ev->ppid = current_ppid();
    ev->uid = (__u32)bpf_get_current_uid_gid();
    ev->kind = PROC_EVENT_MASSDEL;
    ev->aux = v->count; // eşik anındaki sayaç
    ev->aux2 = 0;
    ev->filename[0] = '\0';
    bpf_get_current_comm(ev->comm, sizeof(ev->comm));
    bpf_ringbuf_submit(ev, 0);
}

// stash_destructive, bütün silme/yeniden adlandırmaları başarı sayacı için
// saklar; izlenen mutlak yolları ayrıca çıkış olayı için korur. uptr = kullanıcı
// alanı yol işaretçisi, aux = 0 silme / 1 yeniden adlandırma.
static __always_inline int stash_destructive(const char *uptr, __u32 aux)
{
    __u64 id = bpf_get_current_pid_tgid();
    struct pending_security p = {};
    long n = bpf_probe_read_user_str(p.filename, sizeof(p.filename), uptr);
    // Her çağrı başarı sayacı için pending'e girer; yalnız izlenen mutlak
    // yol tekil security_event olarak yayınlanır.
    if (n <= 1 || p.filename[0] != '/' || !is_watched_path(p.filename))
        p.filename[0] = '\0';
    p.kind = PROC_EVENT_UNLINK;
    p.aux = aux;
    p.pid = (__u32)(id >> 32);
    p.ppid = current_ppid();
    p.uid = (__u32)bpf_get_current_uid_gid();
    bpf_get_current_comm(p.comm, sizeof(p.comm));
    if (bpf_map_update_elem(&pending, &id, &p, BPF_ANY) != 0)
        note_ringbuf_drop(3);
    return 0;
}

SEC("tracepoint/syscalls/sys_enter_unlinkat")
int tp_unlinkat(struct trace_event_raw_sys_enter *ctx)
{
    return stash_destructive((const char *)ctx->args[1], 0);
}

SEC("tracepoint/syscalls/sys_enter_unlink")
int tp_unlink(struct trace_event_raw_sys_enter *ctx)
{
    return stash_destructive((const char *)ctx->args[0], 0);
}

SEC("tracepoint/syscalls/sys_enter_renameat2")
int tp_renameat2(struct trace_event_raw_sys_enter *ctx)
{
    return stash_destructive((const char *)ctx->args[1], 1); // oldname
}

SEC("tracepoint/syscalls/sys_enter_rename")
int tp_rename(struct trace_event_raw_sys_enter *ctx)
{
    return stash_destructive((const char *)ctx->args[0], 1); // oldpath
}

char LICENSE[] SEC("license") = "GPL";
