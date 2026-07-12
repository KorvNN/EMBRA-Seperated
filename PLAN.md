# PLAN — Birleşik davranış tespit motoru (risk × yenilik × bağlam)

## Core Focus (tek cümle)
EMBRA'nın çalışma-zamanı tespitini tek bir modele oturtmak: güvenlik-ilgili her
eylem **öz riski × o süreç için yeni olup olmadığı × bağlamı (kullanıcı/yetki/
hedef)** ile puanlanır; ham-syscall baseline'ın "yeni syscall = alarm" gürültü
katmanı emekli edilir, değeri (süreç-normalliği) bu puanlamanın bir çarpanı olarak
sensöre içerilir. Sigma ve korelasyon bu modelin yanında (dizisel/bilinen-kötü)
kalır.

## Neden (ölçülmüş, yere basan)
- Şu an iki ayrı gürültülü katman var: baseline (521 medium alarm, hepsi zararsız,
  0 TP) ve sensör (296 teknik-etiketli olay ama bazıları bağlamsız: ham soket
  Firefox DNS thread'lerinde bile sabit high).
- Baseline "yeni syscall mı?" sorusu düşük bilgili (read/write/mmap her yerde);
  30 dk sonra donan profil her yeni kod yolunu "başlangıç anomalisi" yapar.
- Doğru soru: "bu süreç, kendisi için YENİ ve öz-riskli bir eylem mi yaptı?"
  Bu iki katmanın işini tek tutarlı puanda birleştirir.

## Model
Bir güvenlik-ilgili sensör olayının severity'si:

    severity = base_risk(eylem_sınıfı)
               ├─ novelty(süreç_kimliği, eylem_sınıfı)   // profil kaynağından
               └─ context(kullanıcı, yetki, hedef_yolu, argüman)

- `base_risk`: eylem sınıfının içsel riski (ör. process injection > mount).
- `novelty`: bu süreç kimliği bu eylem sınıfını daha önce yaptı mı? (profil).
  Yeni = yükseltir, bilinen-normal = düşürür.
- `context`: setuid→root (critical) vs yetki bırakma (info) gibi mevcut bağlam
  kuralları; hedef yol hassas mı; argüman riskli mi.

Süreç kimliği = binary path + (mümkünse) parent zinciri; yalnız `comm` adı DEĞİL
(Firefox "Web Content" hepsini birleştirme sorununu kapatır).

## Mimari (katmanlar)
1. **Sensör kapsam katmanı** (`bpf/` + `execmon/secevents`): güvenlik-ilgili
   eylemlerin yetkili kümesi + öz risk + bağlam kuralları. Kapsam Rock 2'de
   tamamlanır.
2. **Süreç profili / yenilik kaynağı** (`internal/rules` baseline'dan evrilir):
   süreç kimliği başına hangi eylem sınıflarının normal olduğunu öğrenir; kendi
   alarmını BASMAZ, yalnız severity'ye `novelty` çarpanı verir.
3. **Puanlama** (execmon severity kararı): olay severity'si = risk × novelty ×
   context.
4. **Sigma + korelasyon**: değişmez, yanında durur.

---

## Rock 1 — Ham-syscall baseline'ı alarm kaynağından emekli et; profili yenilik-kaynağına çevir
Odak: `internal/rules/engine.go`, `baseline.go` (+ testler).
- `detectDeviationsLocked` timeline alarmı üretmez; `updateBaseline` hazır durumda
  ölü sapma taraması yapmadan doğrudan nil döner (gereksiz CPU yok).
- Öğrenme/finalize/poisoning-guard (`candidateIsPoisoned`, LOLBin-finalize
  ertelemesi)/disk kalıcılığı/`/api/baseline` snapshot AYNEN korunur.
- Profil, süreç kimliği başına "hangi güvenlik-eylem sınıfları normal" sorusunu
  yanıtlayacak biçimde sorgulanabilir bir API kazanır (`IsNovel(identity, class)`
  gibi) — Rock 3 bunu tüketir.
- Ölü config (`min_deviation_syscalls`, `ignore_processes`) parse edilmeye devam
  eder ama açıkça **deprecated/no-op** işaretlenir (startup log + API görünür).
- **Done:** zararsız baseline sapması 0 alarm; profiller/öğrenme/handler sözleşmesi
  korunur; statik profil + lolbin + Sigma + korelasyon + respond davranışı değişmez.
- **Proof:** `go test ./internal/rules/... -v && go test ./... && go vet ./...`
  Testler: (a) publisher pozitif-kontrolü — aynı publisher'dan statik alarm ULAŞIR,
  baseline sapması ULAŞMAZ; (b) profilde sapma gerçekten var ama alarm projeksiyonu
  boş; (c) poisoning-guard + LOLBin-erteleme regresyonu; (d) `/api/baseline`
  enabled/ready/processes/approved/finalized_at öğrenme öncesi+sonrası; (e) respond
  yalnız correlation+mass_delete tetiklenir (bus entegrasyon).

## Rock 2 — Sensör kapsamını tamamla (gerçek, kapsamlı eBPF probe'ları)
Odak: `bpf/syscall_counter.c` (+ `go generate ./internal/ebpf/`), `execmon/`.
Aşağıdaki ATT&CK-eşlemeli tehdit yüzeyini instrument et. Her biri **opsiyonel**
(çekirdek desteklemezse sessizce atlanır, mevcut desen). Probe tipi gerçekçi seçilir.

| Sınıf | Syscall/olay | ATT&CK | Probe | Not |
|---|---|---|---|---|
| Process injection | process_vm_writev, process_vm_readv, pidfd_getfd | T1055 | tracepoint | ptrace zaten var; bunlar kör nokta |
| Credential/keyring | keyctl, add_key, request_key | T1552/T1558 | tracepoint | |
| Boot/kernel tamper | kexec_load, kexec_file_load, reboot | T1542/T1529 | tracepoint | finit/init/delete_module zaten var |
| Perf/trace abuse | perf_event_open | T1055/T1014 | tracepoint | |
| Attr/anti-forensics | chmod/fchmodat, chown ailesi, setxattr/removexattr (hassas yol) | T1222/T1070 | tracepoint + yol filtresi | |
| Fileless exec | execveat(AT_EMPTY_PATH) | T1620 | tracepoint | memfd zaten var |
| İzleme kaçışı | io_uring_setup | T1562 | tracepoint | bilinen syscall-monitoring kör noktası — açıkça işaretle |
| FS gizleme | pivot_root, chroot | T1014/T1211 | tracepoint | mount zaten var |
| Yetki | capset, setgroups | T1548 | tracepoint | setuid/setgid zaten var |
| Backdoor dinleyici | bind/listen (sockaddr parse) | T1571 | tracepoint | roadmap'te ertelenmişti; kapsam kararı |

- Her yeni olay için: kernel-tarafı ucuz filtre (mevcut prefix/istek-kodu deseni),
  userspace'te insan-okur mesaj + öz risk + teknik etiketi.
- **LSM/kprobe alt-katman (bu rock'ta DEĞİL, matris satırı):** TOCTOU-güvenli yol
  çözümü ve derin hook'lar `BPF_LSM` ister; ayrı rock (roadmap Faz ilerisi). Bu
  rock tracepoint ile ulaşılabilir yüzeyi kapsar.
- **Done:** matristeki tracepoint-ulaşılabilir sınıflar event üretir, teknik
  etiketli, çekirdek desteklemezse atlanır; `bpf2go` yeniden üretildi.
- **Proof:** `go generate ./internal/ebpf/ && go build ./... && go test ./...`;
  clang eBPF derlemesi (CI'daki gibi); sınıflandırma saf-fonksiyon + tablo testi;
  mümkün olan sınıflar için `scripts/simulate-detections.sh`'e güvenli tetikleyici.

## Rock 3 — Risk × yenilik × bağlam puanlaması (modelin kalbi)
Odak: `execmon/secevents.go` severity kararı + Rock 1'in yenilik-kaynağı.
- Her sensör olayının severity'si sabit yerine `base_risk × novelty × context`
  ile hesaplanır. Yenilik, Rock 1'in `IsNovel(identity, class)` kaynağından gelir.
- Ham soket örneği: Firefox DNS thread'i için bilinen-normal → düşük; hiç
  açmamış süreç → high. mount: systemd credential churn bilinen-normal → düşük.
- `base_risk` ve context kuralları kod-sabiti + tablo-testli; **yeni config knob'u
  yok** (kullanıcı "az parametre" istedi).
- **Done:** ölçülen FP olayları (ham soket Firefox DNS, mount systemd) düşük
  severity'ye iner; gerçek-yeni riskli eylem high/critical kalır; öz-riski yüksek
  eylem yenilik bilinmese bile taban severity'nin altına düşmez (fail-safe).
- **Proof:** `go test ./internal/collector/execmon/... -v`; tablo testi: (sınıf ×
  yeni/normal × bağlam) → beklenen severity; ölçülen 33 ham-soket + 91 mount FP
  senaryosunu replay et, düşük severity doğrula; gerçek saldırı senaryosu high.

## Rock 4 — Onay/UI/config/doküman'ı modele uydur
Odak: `internal/api`, `frontend/`, `configs/rules.yaml`, `docs/`.
- "Onayla/Onayı kaldır" yeniden tanımlanır: "bu eylem sınıfı bu süreç için
  normaldir" (yenilik çarpanını düşürür) = profil kürasyonu. Enrichment gelene
  kadar anlamsız kalan aksiyon yoksa gizlenir.
- Deprecated config açıkça işaretlenir; Baseline paneli/API yorumları/DETECTIONS/
  ROADMAP yeni modeli anlatır (profil = yenilik kaynağı, alarm değil).
- **Done:** UI/doküman modelle tutarlı; ölü kontrol kullanıcıya etkisiz görünmez.
- **Proof:** `cd frontend && tsc --noEmit && npm run lint && npm run build`;
  `/api/baseline` + onay uçları güncel sözleşme testi.

---

## Kısıtlar (yere basan)
- eBPF C değişimi (Rock 2) `go generate ./internal/ebpf/` (bpf2go) + **sudo restart**
  ister; kullanıcı restart yapar. Yeni tracepoint'ler CO-RE, opsiyonel (yoksa atla).
- "izler ve önerir": sistem değiştirilmez; oto-tepki varsayılan kapalı kalır.
- Tehdit lookup'ları lokal; hedefler dışarı gönderilmez.
- Tek yazar commit; her rock ayrı commit, kullanıcı-kapılı.

## Kapsam DIŞI (ayrı iş / gelecek)
- **B — ağ/dosya kimliği yeniliği**: "ilk kez dış IP'ye bağlandı / ilk kez /etc'ye
  yazdı" (netmon/dnsmon profili). Ayrı yetenek, model bunu da besleyecek biçimde
  tasarlandı ama bu turda değil.
- **BPF_LSM derin hook katmanı** (TOCTOU-güvenli yol) — ayrı rock.
- Süreç profilini kalıcı çok-oturum kimlikle merkezi moda taşımak.
