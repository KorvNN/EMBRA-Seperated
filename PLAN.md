# PLAN — Güvenilir sensör ve deterministik tespit hattı

## Core Focus (tek cümle)
Önce sensörün **gerçekten ne gördüğünü ve ne kaybettiğini kanıtlamak** (telemetri
bütünlüğü + eylem başarısı); ham-syscall baseline'ı ve kanıtlanmamış davranış
öğrenmesini alarm/severity kaynağından uzak tutmak. Severity deterministik
class×qualifier×outcome tablosundan, tespit Sigma/korelasyondan gelir.

## Sıra neden böyle (bağımsız denetim)
Codex'in taze read-only denetimi: en büyük risk tek bir eksik tespit değil,
**sessiz eksik telemetri** — probe attach olamayabilir, ring buffer dolabilir,
decode başarısız olabilir; `/api/health=healthy` görünürken sensör olay
kaybediyor olabilir. Ayrıca sensörler **entry-only** idi: başarısız ptrace/setuid/
mount başarılı gibi severity alıyordu. Bu yüzden önce girdi güvenilirliği ve
return-code semantiği kuruldu. Novelty/shadow-active deneyi sonradan uygulansa da
ürün faydası açık olmadığı ve ek durum/operasyon yükü getirdiği için 2026-08-08'de
tamamen emekli edildi; tarihsel tasarım `PLAN-ADIM4.md` içindedir.

---

## Adım 0 — Telemetri bütünlüğü (SENSÖR NE GÖRÜYOR / NE KAYBEDİYOR)
Odak: `internal/ebpf/loader.go`, `bpf/*.c`, `internal/collector`, `internal/api`.
- **Probe manifesti + attach durumu:** her tracepoint için kernel gereksinimi,
  zorunlu/opsiyonel, attach edildi mi. Opsiyonel probe **sessizce atlanmaz** —
  eksikse görünür.
- **Kayıp sayaçları:** kernel-tarafı ring-buffer drop sayacı; userspace decode/read
  hata sayacı; per-probe son-event heartbeat.
- **Sağlık gerçeği:** `/api/health` yalnız bus drop'u değil, **kernel ring-buffer
  kaybı + attach eksikliği + decode hatası**nı da yansıtır → biri varsa `degraded`.
- **Done:** panel/API her probe için durum + kayıp gösterir; zorunlu probe eksik
  veya olay kaybı varsa health `degraded`.
- **Proof:** `go test ./internal/ebpf/... ./internal/collector/... ./internal/api/...`;
  eksik-tracepoint fixture (degraded assertion); ring-buffer doldurma → drop
  sayacı artışı testi; health degraded regresyonu.

## Adım 1 — Eylem başarısı semantiği (niyet ≠ gerçekleşen)
Odak: `bpf/*.c` (+ `go generate`), `execmon/secevents.go`.
- Mevcut yüksek-riskli syscall'larda **entry→exit korelasyonu + return-code**:
  ptrace, setuid/setgid, mount, bpf, modül, memfd, ham soket. Başarısız deneme
  başarılı eylemle aynı severity/korelasyon girdisi OLMAZ.
- **Done:** başarısız eylem düşük/ayrı severity; başarılı eylem tam severity;
  korelasyon yalnız gerçekleşen eylemi girdi alır.
- **Proof:** `go test ./internal/collector/execmon/...`; başarılı/başarısız return-code
  tablo testi; korelasyon girdisinde başarı şartı regresyonu; `go generate` + clang.

## Adım 2 — Ham-syscall baseline'ını emekli et
Odak: `internal/rules/engine.go`, API ve dashboard.
- `process adı → görülen syscall kümesi` öğrenmesi ve sapma alarmı tamamen
  kaldırıldı. Eski `baseline.json`, yönetim API'leri ve Davranış Profilleri
  sayfası artık runtime yüzeyi değildir.
- Ölçüm gerekçesi: `521 medium / 0 gerçek tehdit`. Migrasyon: eski dosya salt-okunur
  yedek + sıfırdan öğren (kırılgan dönüşüm yok); legacy dosyaya dokunulmaz.
- `learning`, `min_deviation_syscalls` ve `ignore_processes` config yüzeyi kaldırıldı.
- **Done:** baseline CPU/disk/API/UI yüzeyi 0; statik profil/LOLBin/Sigma/
  korelasyon/respond değişmez.
- **Proof:** statik profil + LOLBin publisher pozitif-kontrolü; sıradan süreçte
  profil alarmı negatif-kontrolü; `go test ./... && go vet`.

## Adım 3 — Yetkili canlı doğrulama (gerçek ölçüm)
Odak: `scripts/`, `docs/`.
- **En az 2-3 kernel/distro + container profili**nde yetkili canlı test; yüksek
  event-rate + uzun soak.
- **FP sayısallaştır:** olay/host-saat, alarm/host-gün, severity ve kaynak bazında.
- **TP:** yalnız sentetik matcher değil, **collector'dan başlayan** saldırı senaryosu.
- **Done/Proof:** her ortam için FP/TP raporu; DETECTIONS'daki iddialar bu ölçümle
  güncellenir (aşağı Roadmap disiplini).

## Adım 4 — Fingerprint kimliği + statik severity
Odak: `execmon`, `internal/severity`.
- **Kimlik = parmak izi:** `device+inode+ctime_ns@mount-ns`; `PID+start_time`
  generation doğrulaması, PID-reuse ve TOCTOU kontrolü. Bu değer davranış
  öğrenmek için değil, aynı executable nesnesini olaylar arasında tanımak ve
  sensör bütünlüğünü ölçmek için kullanılır.
- **Severity:** tek statik class×qualifier×outcome tablosu. Başarılı çağrı temel
  seviyeyi, denied bir kademe düşüğünü, failed `low` seviyesini alır.
- **Emekli yüzey:** novelty store, shadow/active mode, candidate/veto, dinamik
  severity, health/config/UI/rapor alanları runtime'da yoktur.
- **Proof:** fingerprint yarış/TOCTOU testleri; tüm politika satırları × üç
  outcome tablo testi; gerçek event builder mapping testi.

## Adım 5 — Yeni probe kapsamı (iteratif)
Odak: `bpf/*.c`, `execmon`. Her satır **cover/partial/defer/accept** kararıyla,
teker teker eklenir; hiçbiri mevcut fingerprint/severity hattını bloke etmez.
- process injection yolları (process_vm_writev/readv, pidfd_getfd, /proc/pid/mem)
- IPv6 connect; UDP/listen/bind + socket lifecycle (backdoor dinleyici)
- keyring (keyctl/add_key), kexec, perf_event_open, capset/setgroups, execveat
- chmod/chown/xattr (partial — dirfd/symlink/ns → LSM'e bağımlı)
- io_uring operasyon görünürlüğü (accept-ilan; gerçek görünürlük LSM/audit)
- yıkıcı depolama (ioctl BLK*/truncate — defer)
Her probe: kernel gereksinimi, zorunlu/opsiyonel, entry/exit, başarı bilgisi,
IPv4/IPv6, namespace kapsamı, drop metriği, canlı-test edilen kernel — Adım 0
manifestine kaydedilir.

---

## Kesişen ilkeler
- **Fail-closed:** eksik telemetri sağlıklı görünmez; zorunlu probe yoksa health
  `degraded` olur.
- **Dürüst fallback:** ham syscall sayacı, kaybolan injection probe'unun EŞDEĞERİ
  DEĞİL — bu durum panelde açıkça "kapsam düştü" diye gösterilir, "görünürlük
  korundu" DENMEZ.
- **Ayrı teslimatlar:** telemetri bütünlüğü / başarı semantiği / baseline emekliliği /
  canlı doğrulama / fingerprint kimliği / statik severity / yeni kapsam — her biri bağımsız
  shippable ve doğrulanabilir; tek dev aktivasyon kapısı YOK.
- **izler ve önerir:** sistem değişmez; oto-tepki varsayılan kapalı; lookup lokal.
- Tek yazar commit; her adım ayrı, kullanıcı-kapılı; kod inline gösterilir.

## Kısıtlar
- eBPF C değişimi `go generate ./internal/ebpf/` + **sudo restart** ister.

## Kapsam DIŞI (önkoşul-bağlı takip)
- **BPF_LSM derin hook** (chmod/bind/io_uring-op TOCTOU-güvenli görünürlük).
- **Ağ/dosya nesne yeniliği** ("ilk kez dış IP / ilk kez /etc'ye yaz") — ürün
  gereksinimi ve ölçülmüş fayda olmadan yeniden açılmaz.
- **Tamper resistance + dışa olay gönderimi:** standalone ajan için temel operasyonel
  risk (park değil — görünür tutulur).
