# PLAN — Birleşik davranış tespit motoru (risk × yenilik × bağlam)

## Core Focus (tek cümle)
Güvenlik-ilgili her eylem **öz riski × o süreç için yeni olup olmadığı (yenilik)
× bağlamı** ile puanlanır; ham-syscall baseline'ın "yeni syscall = alarm" gürültüsü
emekli edilir, değeri (süreç-normalliği) puanlamanın çarpanı olur. Sigma/korelasyon
yanında kalır. Her şey **tek atomik aktivasyon kapısı** arkasında; kapı açılana dek
davranış bugünküyle bit-aynıdır.

## Neden (ölçülmüş)
İki gürültülü katman var: baseline (521 medium, 0 gerçek tehdit) ve sensör (296 olay
ama bazıları bağlamsız: ham soket Firefox DNS thread'inde high). Doğru soru "yeni
syscall mı?" değil, "bu süreç kendisi için YENİ ve öz-riskli bir eylem mi yaptı?".

---

## Model ve puanlama karar tablosu (tek uygulama, normatif)
Kademeler: `info(0) < low(1) < medium(2) < high(3) < critical(4)`.

**Context kuralları — her biri tiplenir:**
- `override`: base_risk'i doğrudan belirler (setuid→root ⇒ critical).
- `hard_floor`: severity bunun altına inemez (yenilik dahil hiçbir şey düşüremez).
- `cap`: severity bunun üstüne çıkamaz.

**Novelty durumları:** `normal · novel · learning · unknown · disabled · error`.

**Puanlama sırası (kesin pseudocode):**
```
r  = base_risk(class)
r  = apply_context_overrides(r, ctx)          # setuid→root=critical, yetki bırak=info
floor = hard_floor(class, ctx)                # kritik sınıf/context (injection, kexec, root)
cap   = max(class_cap(class), floor)          # HARD-FLOOR CAP'e üstün: floor>cap ise floor kazanır
d = (novel:+1, normal:-1, else:0)             # unknown/learning/disabled/error ⇒ 0 (fail-safe)
r = clamp(r + d, floor, cap)                  # yenilik yalnız [floor,cap] içinde oynar
severity = r
```
Sonuç: yenilik tek başına risk üretmez (±1 kademe); düşük-risk olay "yeni" diye
`medium`'u geçemez; kritik sınıf yenilikle **asla** floor'un altına inmez; eksik/
bilinmeyen profil severity'yi düşürmez. Adım 3'te (sınıf × novelty × context) **tam
kombinasyon** tablo-testiyle kanıtlanır.

---

## Adım 0 — Ortak sözleşmeler: kimlik + sınıf + puanlama arayüzü + aktivasyon kapısı
Tek başına davranış değiştirmez.
- **Kalıcı executable kimliği** = `device+inode + inode generation/ctime +
  mount-ns/container` (+ tercihen exec-time digest/build-id). Path/isim yalnız
  **gösterim**. İçerik yerinde değişirse (inode reuse / ctime / digest) yeni profil
  başlatılır — eski normallik zararlı yeni binary'ye miras kalmaz. Bu, çalıştırmalar
  arası öğrenmeyi yeniden kullanılabilir kılar.
- **Geçici yaşam-döngüsü anahtarı** = `PID + start_time (task cookie)` — yalnız
  olayları doğru executable örneğine bağlar; exit'te temizlenir; PID reuse eski
  kimliği taşımaz. (Kalıcı kimlik ≠ yaşam-döngüsü anahtarı — ikisi ayrı.)
- **Parent** = bağlam özniteliği, kalıcı anahtarın parçası DEĞİL.
- **ActionClass** taksonomisi: syscall/olay → güvenlik eylem sınıfı.
- **Arayüzler:** `Score(class,noveltyState,ctx)→severity` (saf); execmon'a enjekte
  değişmez `Novelty(execIdentity,class)→state` (rules'a doğrudan bağımlılık yok;
  timeout/error→`error`).
- **Tek aktivasyon kapısı:** Adım 1–3 çıktısı (baseline emekliliği + yeni event
  emission + puanlama) kapı açılana dek **hiçbir gözlemlenebilir davranış
  değiştirmez**; kapı yalnız *zorunlu probe'lar sağlıklı VE puanlama hazır* iken
  atomik açılır (aşağıda "Atomik rollout").
- **Done/Proof:** arayüz + contract testleri; kimlik çözümleme testleri —
  **cross-exec profil yeniden-kullanımı** (aynı device+inode farklı PID → aynı
  profil) ve **aynı-PID/farklı-start_time izolasyonu**; symlink/path-değişimi;
  kapı kapalıyken severity + event seti + persistence diff'in bugünle bit-aynı olması.

## Adım 1 — Baseline'ı alarm kaynağından emekli et; yenilik-kaynağına çevir
Odak: `internal/rules/engine.go`, `baseline.go`.
- `detectDeviationsLocked` alarm üretmez; `updateBaseline` hazırken nil döner.
- Profil = **kimlik → gözlenen eylem-sınıfları**. **Migrasyon:** eski isim→syscall
  dosyası salt-okunur yedeklenir, yeni profil **sıfırdan öğrenilir** (kırılgan
  dönüşüm yok).
- **Öğrenme politikası (poisoning):**
  - Otomatik olgunlaşma yalnız **düşük-riskli** sınıflar + güvenilir **temiz dönem**.
  - **Medium ve üstü sınıflar** yalnız açık kullanıcı onayı veya bağımsız benign
    provenance ile normalleşir (pencere-içi *başarılı* saldırı bile otomatik
    normal olmaz).
  - **Yalnız başarılı eylem** öğrenilir: profile beslenen TÜM sınıflarda entry/exit
    korelasyonu + return-code (readv/pidfd_getfd/keyring/perf/execveat/capset/
    setgroups dahil).
  - **Sticky quarantine:** pencereyi kirleten olay → o **sınıfı** (tüm kimliği
    değil) karantinaya alır; tanımlı expiry/reset + persistence; restart-testli.
- `min_deviation_syscalls`/`ignore_processes` deprecated/no-op (health/API'de görünür).
- **Kaynak:** öğrenme, 10 sn polling yerine güvenlik-event akışından beslenir; aksi
  halde kaçırma oranı ölçülüp degraded semantiği tanımlanır. Snapshot/version
  tabanlı thread-safe lookup; `read-score-publish-then-learn` sırası; `-race` testi.
- **Done/Proof:** publisher pozitif-kontrol; poisoning/başarı-öğrenme/quarantine/
  sticky-window regresyonu; `/api/baseline` sözleşmesi; `go test ./... && go vet`.

## Adım 2 — Sensör kapsamı: tehdit→gözlemlenebilir→hook→kapsam→boşluk matrisi
Odak: `bpf/*.c` (+ `go generate`), `execmon/`. Karar taksonomisi:
**cover · partial · defer · accept(ilan)**. Her cover/partial opsiyonel; eksikse
sessiz atlama DEĞİL — sağlık sinyaline yansır.

| Tehdit sınıfı | Gözlemlenebilir | Hook | Karar | Not |
|---|---|---|---|---|
| Bellek yazma inject | process_vm_writev | tracepoint+exit | cover | zorunlu-probe |
| Bellek okuma | process_vm_readv | tracepoint+exit | cover | |
| Fd ele geçirme | pidfd_getfd | tracepoint+exit | cover | hedef PID/UID |
| Keyring | keyctl/add_key/request_key | tracepoint+exit | cover | |
| Boot/kernel tamper | kexec_*/reboot | tracepoint+exit | cover | zorunlu-probe |
| Perf/trace | perf_event_open | tracepoint+exit | cover | capability etiketi |
| Fileless exec | execveat(AT_EMPTY_PATH) | tracepoint+exit | cover | |
| Yetki | capset/setgroups | tracepoint+exit | cover | |
| FS gizleme | pivot_root/chroot | tracepoint+exit | cover | context'siz teknik etiketi yok |
| Attr/anti-forensics | chmod/chown/setxattr | tracepoint | **partial** | dirfd/symlink/ns çözülmez; çözülemeyen-yol oranı yayınlanır; tam karar LSM |
| İzleme kör-noktası | io_uring op'ları | — | **accept** | setup cover değil; op görünürlüğü LSM/audit |
| Yıkıcı depolama | ioctl(BLK*)/truncate | — | **defer** | mass_delete bunları TETİKLEMEZ (dürüst boşluk) |
| W^X | mprotect(PROT_EXEC) | tracepoint | **defer** | JIT; W→X durum takibi |
| seccomp/prctl | prctl/seccomp | tracepoint | **defer** | |
| userfaultfd | userfaultfd | tracepoint | **defer** | |
| eBPF map ops | bpf(MAP_*) | tracepoint | **defer** | |
| Backdoor dinleyici | bind+listen | — | **defer** | socket state korelasyonu → netmon |

- **Zorunlu-probe kümesi** açıkça tanımlı (injection + kernel-tamper). **Aktivasyon
  kapısı, zorunlu probe eksik/sağlıksızsa KAPALI kalır** (fail-closed; degraded
  görünürlük tek başına yetmez).
- **Readiness sinyali** = attach/link durumu + ring-buffer heartbeat/güvenli canary
  + decode-error + dropped-event + identity-resolution-error. (Gerçek tehdit olayı
  değil — temiz sistemde injection/kexec hiç olmaz; "son-event" yalnız telemetri.)
  Per-program attach izolasyonu (bir hata collector'ı düşürmez).
- **Done/Proof:** `go generate && go build ./... && go test ./...`; clang eBPF
  derlemesi; eksik-tracepoint kernel fixture (skip/degraded); yetkili CI'da ≥2
  kernel-yeteneği profili + explicit degraded assertion.

## Adım 3 — Puanlama (risk × yenilik × bağlam) — modelin kalbi + atomik açılış
Odak: `execmon/secevents.go`; Adım 0 arayüzleri.
- Karar tablosu uygulanır; novelty Adım 0 callback'inden.
- **Puanlanan olay türleri — normatif tablo (mevcut event.Type):**
  - **score** (novelty×context uygulanır): `file_open`, `ptrace`, `setid`, `kmod`,
    `memfd`, `bpf`, `setgid`, `mount`, `namespace`, `rawsock`, `unlink` + Adım-2'nin
    yeni sensör sınıfları (proc_vm_*, pidfd_getfd, keyring, kexec, perf, execveat,
    capset/setgroups, pivot_root/chroot).
  - **preserve** (severity DEĞİŞMEZ — respond/korelasyon/threat girdisi):
    `mass_delete` (respond tetikçisi), `net_connect` (korelasyon zinciri girdisi),
    `dns_query` (IOC eşleşmesi), `alert` (motorun kendi çıktısı), `process_exec`/
    `process_exit` (kimlik/yaşam-döngüsü).
  - **defer**: `net_connect`/`dns_query` üzerinden ağ-nesnesi yeniliği → B işi.
- Puanlama **immutable canonical event'i değiştirmez**: scored timeline **kopyası**
  üretilir veya ayrı `base_severity` alanı tutulur; korelasyon/respond canonical'ı
  (type/fields/base_severity) bit-aynı görür (subscriber-sırası/race yok). Bus
  contract testi + her zincir input bit-eşdeğerlik testi.
- **Atomik rollout:** Adım 1–3 commit'leri kapı KAPALI (dormant) iner; kapı yalnız
  *zorunlu probe'lar sağlıklı + puanlama hazır* iken açılır — baseline emekliliği +
  yeni severity aynı anda devreye girer, yarım-açık boşluk yok.
- **Done/Proof:** (sınıf × novelty × context) tam kombinasyon tablo-testi (floor/cap/
  veto/fail-safe); BPF fixture→decode→identity→novelty→score→publish uçtan uca;
  ölçülen 33 ham-soket + 91 mount FP düşük severity'ye iner, gerçek-yeni riskli high;
  beklenenler **bağımsız elle-onaylı tehdit-senaryo manifesti**nden; önce/sonra FP/TP
  confusion matrix; her korelasyon zincirinin input type/fields bit-eşdeğerlik testi.

## Adım 4 — Onay/UI/config/doküman'ı modele uydur
Odak: `internal/api`, `frontend/`, `configs/rules.yaml`, `docs/`.
- "Onayla" = "bu eylem sınıfı bu kimlik için normaldir" (kürasyon); UI **tam identity
  fingerprint** gösterir, onay binary sürümü/container sınırıyla scope'lanır.
- Deprecated config health/API'de + migration + kaldırılma sürümü.
- Baseline paneli/DETECTIONS/ROADMAP yeni modeli anlatır.
- **Done/Proof:** approve→persist→restart→event→severity düşüşü + unapprove→geri
  dönüş uçtan uca; frontend `tsc/lint/build`; onay+`/api/baseline` sözleşme testi.

---

## Atomik rollout ve deploy edilebilirlik
- **Durum makinesi (persisted):** `dormant → active → degraded`. Aktivasyon **tek
  yönlü** ve açık koşullu (zorunlu probe sağlıklı + puanlama hazır + Adım 4 dormant-
  deploy edilmiş). Aktivasyon sonrası zorunlu probe sağlığı düşerse **degraded**'a
  geçer (salınım yok); geri dönüş açık **rollback prosedürü**yle.
- **Degraded fallback (asla kör kalma):** degraded durumda **legacy baseline yeniden
  etkinleştirilir** (veya eşdeğer yedek sensör) — zorunlu injection/kernel-tamper
  coverage geri gelene dek görünürlük korunur. Panelde durum açıkça gösterilir.
- **Gate KAPALI = bugünkü davranış, aynen:** legacy baseline alarmı SÜRER; yeni
  severity YOK. Emeklilik ve yeni puanlama yalnız atomik aktivasyon branch'inde
  gerçekleşir — legacy ve yeni yollar gate ile açıkça dallanır.
- **Yeni profil ayrı versioned shadow store'da** tutulur; legacy baseline dosyasına
  aktivasyona kadar DOKUNULMAZ (persistence diff bugünle bit-aynı kalır).
- **Adım 4 (UI/onay/doküman) aktivasyonun readiness önkoşuludur** — gate açılmadan
  önce dormant deploy edilir; aktif model yanlış UI/onay davranışı sunmaz.
- Her ara adımın gate-kapalı proof'u: uçtan uca event seti, severity, respond/
  korelasyon çıktısı bugünle bit-aynı; **legacy persistence bit-aynı** — versioned
  shadow store izin verilen **tek** ek yan etkidir.

## Kesişen ilkeler
- **Fail-closed:** zorunlu probe yoksa kapı açılmaz.
- **Kimlik = parmak izi** (device+inode+ns); PID+start_time yalnız yaşam-döngüsü.
- **Coupling yok:** execmon→rules enjekte callback; puanlanan olaylar whitelist.
- **izler ve önerir:** sistem değişmez; oto-tepki varsayılan kapalı; lookup lokal.
- Tek yazar commit; her adım ayrı, kullanıcı-kapılı; kod inline gösterilir.

## Kısıtlar
- eBPF C değişimi `go generate ./internal/ebpf/` + **sudo restart** ister.

## Kapsam DIŞI (önkoşul-bağlı takip)
- **BPF_LSM derin hook** (chmod/bind/io_uring-op TOCTOU-güvenli görünürlük).
- **Ağ/dosya nesne yeniliği** ("ilk kez dış IP / ilk kez /etc'ye yaz") — netmon/dnsmon.
- W^X, seccomp/prctl, userfaultfd, eBPF map ops, bind/listen — matriste `defer`.
