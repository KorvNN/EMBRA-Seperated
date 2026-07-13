# PLAN — Birleşik davranış tespit motoru (risk × yenilik × bağlam)

## Core Focus (tek cümle)
EMBRA'nın çalışma-zamanı tespitini tek modele oturtmak: güvenlik-ilgili her eylem
**öz riski × o süreç için yeni olup olmadığı (yenilik) × bağlamı** ile puanlanır;
ham-syscall baseline'ın "yeni syscall = alarm" gürültüsü emekli edilir, değeri
(süreç-normalliği) puanlamanın çarpanı olur. Sigma/korelasyon yanında kalır.

## Neden (ölçülmüş)
Şu an iki gürültülü katman var: baseline (521 medium, 0 gerçek tehdit) ve sensör
(296 olay ama bazıları bağlamsız: ham soket Firefox DNS thread'inde bile high).
Doğru soru "yeni syscall mı?" değil, "bu süreç kendisi için YENİ ve öz-riskli bir
eylem mi yaptı?".

---

## Model ve puanlama karar tablosu (açık, tek uygulama)
`severity = floor/cap kurallarıyla( base_risk(sınıf), novelty(kimlik,sınıf), context )`

**base_risk** — eylem sınıfının içsel riski, ayrık kademe:
`info(0) < low(1) < medium(2) < high(3) < critical(4)`.

**novelty** — ayrık durumlar, her biri tanımlı:
`normal` (bu kimlik bu sınıfı onaylı/olgun olarak yapmış) · `novel` (ilk kez) ·
`learning` (kimlik henüz olgunlaşmadı) · `unknown` (kimlik çözülemedi) ·
`disabled` (profil kapalı) · `error` (lookup hata/timeout).

**Kurallar (değişmez):**
1. **Yenilik tek başına risk üretmez:** en fazla **±1 kademe** oynatır.
   `novel` → +1, `normal` → −1, diğerleri → 0 (fail-safe: base_risk aynen).
2. **Düşük-risk tavanı:** `base_risk ≤ low` olan olay, yenilik yüzünden
   **`medium`'u geçemez** (io_uring/perf/keyring/bind "yeni" diye high olmaz).
3. **Kritik floor:** `base_risk ≥ high` sınıflar (process injection, kernel
   tamper, root escalation) yenilikle **ASLA düşürülmez** (`normal` olsa bile
   base_risk taban kalır — "alıştım" saldırıyı gizleyemez).
4. **context vetosu:** bağlam kuralları (setuid→root critical, yetki bırakma info,
   hedef hassas yol) base_risk'i override edebilir; yenilikten ÖNCE uygulanır.
5. **fail-safe:** `unknown/learning/disabled/error` → severity = context'li
   base_risk (yenilik etkisi yok). Eksik profil asla severity düşürmez.

Bu tablo Adım 3'te saf fonksiyon + tam kombinasyon tablo-testi olarak kanıtlanır.

---

## Adım 0 — Ortak sözleşmeler: kimlik + eylem-sınıfı + puanlama arayüzü + feature-gate
Diğer tüm adımlar bunun üstüne oturur; tek başına davranış değiştirmez.
- **ProcessIdentity**: exec anında kernel verisinden `device+inode` (+ mümkünse
  build-id/digest), `mount-ns/container`, ve `PID + start_time (task cookie)`.
  Path yalnız **gösterim**; anahtar değil. Parent bir **bağlam özniteliği**, stabil
  anahtarın parçası değil (systemd/shell/tarayıcı aynı binary'yi bölmesin).
- **PID yaşam döngüsü**: identity `PID+start_time` ile anahtarlanır; exit'te
  temizlik; PID reuse eski kimliği yeni sürece taşımaz.
- **ActionClass taksonomisi**: syscall/olay → güvenlik eylem sınıfı eşlemesi
  (ör. `proc_write_inject`, `keyring_access`, `kernel_module`, `raw_socket`).
- **Scoring arayüzü**: `Score(class, noveltyState, context) → severity` (saf).
- **Novelty arayüzü**: execmon'a **enjekte edilen değişmez callback**
  `Novelty(identity, class) → state`; rules.Engine'e doğrudan bağımlılık YOK;
  timeout/error → `error` durumu (fail-safe).
- **Feature-gate**: yeni profil/puanlama üretimde severity'yi Adım 3 aktifleşene
  kadar ETKİLEMEZ; her ara commit deploy edilebilir (kapı kapalı = eski davranış).
- **Done/Proof:** arayüzler + contract testleri; identity çözümleme birim testi
  (device+inode, ns, start_time, path-değişimi, symlink); feature-gate kapalıyken
  severity'nin bit-aynı kaldığını gösteren test.

## Adım 1 — Ham-syscall baseline'ı alarm kaynağından emekli et; yenilik-kaynağına çevir
Odak: `internal/rules/engine.go`, `baseline.go`.
- `detectDeviationsLocked` timeline alarmı üretmez; `updateBaseline` hazır durumda
  ölü tarama yapmadan nil döner.
- Profil veri modeli **kimlik → gözlenen eylem-sınıfları** olur (isim→syscall-seti
  değil); Adım 0 kimliğini kullanır; disk şeması migrasyonu + geriye uyum.
- **Öğrenme politikası (poisoning'e karşı):**
  - **Yüksek-riskli sınıflar otomatik "normal" öğrenilmez** — yalnız açık kullanıcı
    onayıyla normalleşir.
  - **Yalnız başarılı eylem öğrenilir**: entry/exit korelasyonuyla return-code;
    başarısız injection/kexec/chmod profile yazılmaz.
  - Poisoning kararı öğrenme penceresinin **tamamındaki** güvenlik olaylarının
    sticky durumuna dayanır (yalnız son-tur lolbin değil).
- `min_deviation_syscalls`/`ignore_processes` **deprecated/no-op**; parse edilir,
  health/API/log'da durum görünür.
- **Novelty öğrenmesi kaynağı**: 10 sn polling snapshot kısa-ömürlü süreci kaçırır;
  öğrenme aynı güvenlik-event akışından beslenir **veya** kaçırma oranı ölçülüp
  açık degraded semantiği tanımlanır.
- **Thread-safe lookup**: snapshot/version tabanlı; import/reset/approve/finalize
  sırasında tutarlı; `read-score-publish-then-learn` sırası (ilk olay kendini
  "normal" öğrenmesin); `go test -race` lifecycle testi.
- **Done/Proof:** publisher pozitif-kontrol (statik alarm ulaşır, baseline sapması
  ulaşmaz); poisoning-guard + başarılı-eylem-öğrenme + sticky-window regresyonu;
  `/api/baseline` sözleşmesi; `go test ./... && go vet ./...`.

## Adım 2 — Sensör kapsamı: tehdit→gözlemlenebilir→hook→kapsam→boşluk matrisi
Odak: `bpf/*.c` (+ `go generate`), `execmon/`. Bir syscall listesi DEĞİL; her satır
**cover / defer / accept** kararıyla işaretli. Her olay opsiyonel (yoksa **degraded**,
sessiz atlama değil).

| Tehdit sınıfı | Gözlemlenebilir | Hook | Karar | Not |
|---|---|---|---|---|
| Bellek yazma injection | process_vm_writev | tracepoint+exit | cover | ayrı sınıf |
| Bellek okuma | process_vm_readv | tracepoint | cover | farklı capability/intent |
| Fd ele geçirme | pidfd_getfd | tracepoint | cover | hedef PID/UID context |
| Keyring | keyctl/add_key/request_key | tracepoint | cover | T1552/T1558 |
| Boot/kernel tamper | kexec_load/kexec_file_load/reboot | tracepoint+exit | cover | başarı şart |
| Perf/trace abuse | perf_event_open | tracepoint | cover | capability etiketi |
| Attr/anti-forensics | chmod/chown/setxattr | tracepoint | **best-effort** | dirfd/symlink/ns çözülmez → LSM'e bağımlı |
| Fileless exec | execveat(AT_EMPTY_PATH) | tracepoint | cover | |
| İzleme kör-noktası | io_uring op'ları | — | **accept (ilan)** | setup "cover" DEĞİL; op görünürlüğü LSM/audit adımı |
| FS gizleme | pivot_root/chroot | tracepoint | cover | context'siz teknik etiketi verme |
| Yetki | capset/setgroups | tracepoint | cover | |
| W^X / shellcode | mprotect(PROT_EXEC) | tracepoint | **defer** | JIT gürültüsü, W→X durum takibi ister |
| seccomp/prctl kaçış | prctl/seccomp | tracepoint | **defer** | context modeli ister |
| userfaultfd exploit | userfaultfd | tracepoint | **defer** | |
| eBPF map ops | bpf(MAP_*) | tracepoint | **defer** | PROG_LOAD zaten cover |
| Backdoor dinleyici | bind+listen lifecycle | — | **defer** | socket state korelasyonu → netmon adımı |
| Yıkıcı depolama | ioctl(BLK*) / truncate flood | tracepoint | **accept** | mass_delete zaten cover |

- Her cover: kernel-tarafı ucuz filtre + userspace insan-okur mesaj + öz risk;
  **teknik etiketi yalnız context yeterliyse**, aksi halde capability etiketi.
- **Fail-closed:** probe attach durumu health/API/metric'te görünür; zorunlu
  yüksek-risk probe eksikse **degraded**. **Per-program attach izolasyonu**: bir
  attach hatası tüm collector'ı düşürmez. Dropped-event sayaçları.
- **Done/Proof:** matris satırları (cover) event üretir, teknik/capability etiketli;
  `go generate ./internal/ebpf/ && go build ./... && go test ./...`; clang eBPF
  derlemesi; eksik-tracepoint kernel fixture testi (skip/degraded assertion);
  yetkili CI'da en az iki kernel-yeteneği profili.

## Adım 3 — Puanlama (risk × yenilik × bağlam) — modelin kalbi
Odak: `execmon/secevents.go` severity kararı; Adım 0 Score/Novelty arayüzleri.
- Yukarıdaki **karar tablosu** uygulanır. Novelty Adım 0 callback'inden gelir.
- **Puanlanan olay türleri whitelist'lenir:** mass_delete ve korelasyon-girdisi
  olaylarının severity'si DEĞİŞMEZ (respond/korelasyon sözleşmesi korunur).
- **Done/Proof:** (sınıf × novelty-durumu × context) tam kombinasyon tablo-testi
  floor/cap/veto/fail-safe kurallarını kanıtlar; BPF fixture'dan decode→identity→
  novelty→score→publish uçtan uca event testi; ölçülen 33 ham-soket + 91 mount FP
  senaryosu düşük severity'ye iner, gerçek-yeni riskli eylem high/critical kalır;
  beklenen değerler **bağımsız, elle onaylı tehdit-senaryo manifesti**nden (model
  sabitinden değil); önce/sonra FP/TP confusion matrix raporu.

## Adım 4 — Onay/UI/config/doküman'ı modele uydur
Odak: `internal/api`, `frontend/`, `configs/rules.yaml`, `docs/`.
- "Onayla" = "bu eylem sınıfı bu kimlik için normaldir" (yenilik çarpanını düşürür)
  = profil kürasyonu; UI **tam identity fingerprint'ini** gösterir, onay binary
  sürümü/container sınırıyla scope'lanır (path devralma güveni miras alamaz).
- Deprecated config health/API'de görünür + dokümante migration + kaldırılma sürümü.
- Baseline paneli/DETECTIONS/ROADMAP yeni modeli anlatır.
- **Done/Proof:** approve→persist→restart→event→severity düşüşü ve unapprove→geri
  dönüş uçtan uca; frontend `tsc/lint/build`; `/api/baseline`+onay sözleşme testi.

---

## Kesişen ilkeler
- **Deploy edilebilirlik:** her ara commit feature-gate arkasında deploy edilebilir;
  Adım 3 aktifleşene kadar yeni profil severity'yi etkilemez.
- **Fail-closed > fail-open:** eksik güvenlik kapsamı sağlıklı görünmez; degraded.
- **Kimlik = parmak izi:** device+inode+ns+start_time; path/isim yalnız gösterim.
- **Coupling:** execmon → rules doğrudan bağımlı olmaz; enjekte novelty callback.

## Kısıtlar
- eBPF C değişimi (Adım 2) `go generate ./internal/ebpf/` + **sudo restart** ister.
- "izler ve önerir"; oto-tepki varsayılan kapalı. Tehdit lookup lokal.
- Tek yazar commit; her adım ayrı, kullanıcı-kapılı.

## Kapsam DIŞI (önkoşul-bağlı takip işleri)
- **BPF_LSM derin hook** (TOCTOU-güvenli yol; chmod/bind/io_uring-op görünürlüğü) —
  tracepoint sürümü açık kapsam sınırlarıyla ship edilir, bu iş onun önkoşuludur.
- **Ağ/dosya nesne yeniliği** ("ilk kez dış IP / ilk kez /etc'ye yaz") — netmon/
  dnsmon profili; model bunu besleyecek biçimde tasarlandı.
- W^X, seccomp/prctl, userfaultfd, eBPF map ops, bind/listen — matriste `defer`.
