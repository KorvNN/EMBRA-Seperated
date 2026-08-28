# PLAN — Güvenilir sensör → birleşik davranış motoru

## Core Focus (tek cümle)
Önce sensörün **gerçekten ne gördüğünü ve ne kaybettiğini kanıtlamak** (telemetri
bütünlüğü + eylem başarısı), sonra gördüğü olayları **öz risk × yenilik × bağlam**
ile puanlamak; ham-syscall baseline'ı alarm kaynağından emekli etmek. Sigma/
korelasyon yanında kalır.

## Sıra neden böyle (bağımsız denetim)
Codex'in taze read-only denetimi: en büyük risk tek bir eksik tespit değil,
**sessiz eksik telemetri** — probe attach olamayabilir, ring buffer dolabilir,
decode başarısız olabilir; `/api/health=healthy` görünürken sensör olay
kaybediyor olabilir. Ayrıca sensörler **entry-only**: başarısız ptrace/setuid/
mount başarılı gibi severity alıyor. Bu yüzden "daha akıllı puanlama" **önce
gelmez** — güvenilmez girdiyi sofistike işlemek olur. Önce girdiyi güvenilir kıl.

## Model (puanlama — Adım 4'te uygulanır, referans)
Kademeler: `info(0)<low(1)<medium(2)<high(3)<critical(4)`. Context kuralları
tiplenir: `override / hard_floor / cap`. Novelty durumları: `normal/novel/learning/
unknown/disabled/error`.
```
r = base_risk(class); r = apply_context_overrides(r, ctx)
floor = hard_floor(class,ctx); cap = max(class_cap(class), floor)
d = (novel:+1, normal:-1, else:0)          # unknown/learning/disabled/error ⇒ 0
r = clamp(r + d, floor, cap); severity = r
```
Yenilik tek başına risk üretmez (±1 kademe); düşük-risk "yeni" diye medium'u geçmez;
kritik sınıf yenilikle floor altına inmez; bilinmeyen profil severity düşürmez.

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

## Adım 2 — Baseline'ı alarm kaynağından emekli et
Odak: `internal/rules/engine.go`, `baseline.go`.
- `detectDeviationsLocked` alarm üretmez (varsayılan kapalı; istenirse shadow/low
  telemetri). Öğrenme/finalize/poisoning-guard/disk/`/api/baseline` korunur.
- Ölçüm gerekçesi: `521 medium / 0 gerçek tehdit`. Migrasyon: eski dosya salt-okunur
  yedek + sıfırdan öğren (kırılgan dönüşüm yok); legacy dosyaya dokunulmaz.
- `min_deviation_syscalls`/`ignore_processes` deprecated/no-op (health/API'de görünür).
- **Done:** baseline timeline alarmı 0; profiller/handler korunur; statik/lolbin/
  Sigma/korelasyon/respond değişmez.
- **Proof:** publisher pozitif-kontrol (statik ulaşır, baseline ulaşmaz); poisoning
  regresyonu; `/api/baseline` sözleşmesi; `go test ./... && go vet`.

## Adım 3 — Yetkili canlı doğrulama (gerçek ölçüm)
Odak: `scripts/`, `docs/`.
- **En az 2-3 kernel/distro + container profili**nde yetkili canlı test; yüksek
  event-rate + uzun soak.
- **FP sayısallaştır:** olay/host-saat, alarm/host-gün, severity ve kaynak bazında.
- **TP:** yalnız sentetik matcher değil, **collector'dan başlayan** saldırı senaryosu.
- **Done/Proof:** her ortam için FP/TP raporu; DETECTIONS'daki iddialar bu ölçümle
  güncellenir (aşağı Roadmap disiplini).

## Adım 4 — Kimlik + novelty scoring (shadow → aktif)
Odak: `execmon`, `internal/novelty` + `internal/score` (yeni paketler),
Adım 0 sağlık kapısı.
- **Kimlik = parmak izi:** kalıcı `device+inode+ctime_ns` + mount-ns (ayrı alan);
  exec-time digest/build-id **opsiyonel, Adım 5+/LSM işi** (aktivasyon güveni
  gerektirirse yeniden değerlendirilir); `PID+start_time` yalnız yaşam-döngüsü.
  İçerik değişiminde yeni profil. Detay: PLAN-ADIM4.md.
- **Puanlama:** yukarıdaki karar tablosu; novelty kaynağı `internal/novelty`
  (yeni paket; rules'taki emekli baseline profilleri ayrı kalır), enjekte
  arayüzden (execmon→novelty doğrudan bağımlılık yok; store hatası→fail-safe
  base_risk).
- **Poisoning:** hesaplanan base-sonucu high/critical olan davranış otomatik
  öğrenilmez (onay şart — sticky, sınıf adına değil sonuca bağlı); yalnız
  başarılı eylem (Adım 1 return-code); alarm tetikleyen event gecikmeli-commit
  + veto ile öğrenme dışı.
- **Whitelist (normatif):** score = file_open/ptrace/setid/kmod/memfd/bpf/setgid/
  mount/namespace/rawsock/unlink (+Adım 5); preserve = mass_delete/net_connect/
  dns_query/alert/process_exec/exit; tek akış + yerinde puanlama, `base_severity`
  her zaman yazılır; korelasyon/respond **çıktı-eşdeğerliği** regresyonla
  garanti edilir (severity okumadıkları kod-doğrulandı ve testle kilitlenir);
  Sigma yüzeyi scoring alanlarını görmez (taxonomy dışlaması).
- **Shadow-önce:** scoring önce shadow modda ölçülür (Adım 3 ortamında), FP/TP
  confusion matrix ile doğrulanınca aktif edilir. Zorunlu telemetri (Adım 0)
  sağlıklı değilse aktif EDİLMEZ.
- **Done/Proof:** (sınıf×novelty×context) tam kombinasyon tablo-testi; uçtan uca
  fixture→identity→novelty→score→publish; ölçülen ham-soket/mount FP düşer, gerçek-
  yeni riskli high; bağımsız tehdit-senaryo manifesti; her zincir input bit-eşdeğerlik.

## Adım 5 — Yeni probe kapsamı (iteratif, scoring'in önkoşulu DEĞİL)
Odak: `bpf/*.c`, `execmon`. Her satır **cover/partial/defer/accept** kararıyla,
teker teker eklenir; hiçbiri Adım 4 aktivasyonunu bloke etmez.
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
- **Fail-closed:** eksik telemetri sağlıklı görünmez; zorunlu probe yoksa scoring aktif olmaz.
- **Dürüst fallback:** degraded'da syscall-set baseline, kaybolan injection probe'unun
  EŞDEĞERİ DEĞİL — bu durum panelde açıkça "kapsam düştü" diye gösterilir, "görünürlük
  korundu" DENMEZ.
- **Ayrı teslimatlar:** telemetri bütünlüğü / başarı semantiği / baseline emekliliği /
  canlı doğrulama / identity-novelty shadow / scoring / yeni kapsam — her biri bağımsız
  shippable ve doğrulanabilir; tek dev aktivasyon kapısı YOK.
- **izler ve önerir:** sistem değişmez; oto-tepki varsayılan kapalı; lookup lokal.
- Tek yazar commit; her adım ayrı, kullanıcı-kapılı; kod inline gösterilir.

## Kısıtlar
- eBPF C değişimi `go generate ./internal/ebpf/` + **sudo restart** ister.

## Kapsam DIŞI (önkoşul-bağlı takip)
- **BPF_LSM derin hook** (chmod/bind/io_uring-op TOCTOU-güvenli görünürlük).
- **Ağ/dosya nesne yeniliği** ("ilk kez dış IP / ilk kez /etc'ye yaz") — Adım 4 modeli besler.
- **Tamper resistance + dışa olay gönderimi:** standalone ajan için temel operasyonel
  risk (park değil — görünür tutulur).
