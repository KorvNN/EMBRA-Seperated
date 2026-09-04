# EMBRA — İş Panosu

> Kısa durum panosu. Faz detayları ve gerekçeler: [`docs/ROADMAP.md`](docs/ROADMAP.md).
> Son güncelleme: 2026-08-03.

> **❄️ Yeni yüzey donduruldu (2026-07-10).** Karar: 8 günde geniş bir dikey
> dilim kuruldu (collector matrisi, Sigma motoru, korelasyon, threat-intel +
> domain IOC, DNS görünürlüğü, baseline yönetimi). Artık yeni özellik
> **açılmıyor**; mevcut yetenekleri "iyi demo"dan "güvenilir araca" taşıma
> fazındayız. Sıkılaştırma (Faz 4) dahil tüm yeni yüzey, sağlamlaştırma
> bitene kadar bekliyor.

---

## 🎯 ŞU ANKİ ODAK — Sağlamlaştırma Fazı

Amaç: tespit kalitesini **iddia**dan **ölçüm**e taşımak, çekirdeğe değen
katmanı test altına almak, bilinen FP'leri kökten kapatmak.

> **Durum sözlüğü (dürüstlük):** "kodlandı" ≠ "birim testli" ≠ "yetkili canlı
> doğrulandı" ≠ "çok-kernel/distro doğrulandı" ≠ "operasyonel". Bir madde yalnız
> gerçekten ulaştığı durumu iddia eder. `docs/DETECTIONS.md` 🟢'leri **prosedür
> bazlı** okunmalı; bir taktik altında tek ham sinyal olması "taktik kapsandı"
> demek değildir.

### S1 · Tespit kalitesi (ölçülmüş, iddia değil)
Her tespit yeteneğini bilerek tetikle → yakalandığını **ve** FP üretmediğini kaydet.
- [x] **ATT&CK katmanı**: ham güvenlik event'leri (ptrace/setid/kmod/bpf/rawsock/
      mount/ns/unlink/memfd/net/dns) emisyon anında MITRE tekniğiyle etiketlenir;
      Sigma `tags:` → teknik türetimi; alarm detayında MITRE'ye bağlı rozet (2026-07-10)
- [x] **Korelasyon zincirleri**: `privesc_shell` (T1068), `rootkit_evasion` (T1014),
      `cred_exfil` (shadow/ssh-key okuma→dış bağlantı, T1552) — her biri pozitif + FP testli (2026-07-10)
- [x] **Impact sensörü**: çekirdek-tarafı per-PID hız sayacı — 4 sn'de 80+ silme/rename
      = `mass_delete` (T1485, ransomware/wiper); tüm yolları sayar, tek olay basar (2026-07-10)
- [x] **Derinlik**: LD_PRELOAD/systemd/profile.d kalıcılık yolları + file_open ATT&CK
      etiketleri + revshell yorumlayıcı varyantları (awk/gawk/tclsh/expect) (2026-07-10)
- [x] **Kapsam matrisi** (`docs/DETECTIONS.md`): 8 taktik 🟢, Impact dahil; tek 🟡 Discovery
      (ham soket), Lateral kapsam dışı (tek host) — genişlik+derinlik görünür
- [x] Regresyon tablosu: teknik → alarm/severity → doğrulayan test → `docs/DETECTIONS.md` (2026-07-10)
- [x] dnsmon: `dig` zararlı domain → dns_query + IP flag (2026-07-10)
- [x] Saldırı simülasyon seti — `scripts/simulate-detections.sh` güvenli `/tmp`
      + loopback senaryolarıyla collector→Sigma→SQLite API hattını ve dört kural
      ID'sini doğrular; komut→Sigma eşleşme regresyonu testli. Dört alarm çalışan
      EMBRA üzerinde canlı doğrulandı; pipe-to-shell kuralına mutlak `/bin` ve
      `/usr/bin` shell argv varyantları eklendi (2026-07-12)
  - [x] Sigma senaryoları: curl indir-çalıştır, `chmod +x /tmp`, wget→`/tmp`
        ve `wget|sh` pipe-to-shell desenleri

### S2 · FP disiplini
- [x] **LOLBin sıralı event zinciri**: shipped curl `[connect, execve]`
      yaşam-boyu kuralı kaldırıldı; `curl/wget connect → aynı parent altında
      /tmp|/var/tmp|/dev/shm exec` sıra + parent + pencere korelasyonuna taşındı.
      Normal sibling, farklı parent, loopback ve expiry FP testli (2026-07-11)
- [x] Eski syscall-baseline emekli edildi: gürültülü alarm emisyonundan sonra
      öğrenme/store/API/UI yüzeyi de kaldırıldı; statik profil/LOLBin/Sigma/
      korelasyon çalışmaya devam eder (2026-08-03)
- [ ] **Güvenilir sensör → birleşik davranış motoru** (tam tasarım: [`PLAN.md`](PLAN.md)).
      Bağımsız denetim (Codex, 2026-07-12): en büyük risk tek eksik tespit değil,
      **sessiz eksik telemetri** — `/api/health=healthy` iken probe attach olamamış
      / ring-buffer dolmuş / decode kaybetmiş olabilir; ayrıca sensörler **entry-only**
      (başarısız ptrace/setuid/mount başarılı gibi severity alıyor). Sıra: önce
      güvenilir girdi, sonra akıllı puanlama.
  - [x] **Adım 0 — Telemetri bütünlüğü:** probe manifesti + attach durumu, kernel
        ring-buffer drop + userspace decode hata sayaçları; `/api/health` kernel
        kaybını da yansıtır → biri varsa degraded (`25b12b0`, `4b76215`). Canlı
        doğrulandı: 19 dk koşumda 2264 açılış-drop'u görünür oldu (steady leak değil)
  - [x] **Adım 1 — Eylem başarısı:** enter→exit/return-code ile outcome (success/
        denied/failed)+errno; ptrace/set*id/set*gid/bpf/modül taşındı (`f927d3f`).
        Canlı doğrulandı: denied setuid(0) artık critical değil high. Kalan kısım
        Rock A0 ile kapandı (aşağıda, `22f4952`): mount/umount + tüm kalan
        sınıflar exit-korelasyonlu; correlate success-gating eklendi
  - [x] **Adım 2 — Baseline emekliliği:** ham-syscall baseline alarmı
        ölçümde 521→101 medium / 0 gerçek tehdit verdiği için önce emisyonu,
        ardından artık tüketilmeyen öğrenme, `baseline.json`, API ve Davranış
        Profilleri UI yüzeyi kaldırıldı. Tek davranış öğrenme kaynağı
        `internal/novelty`; statik profil/LOLBin korunuyor (2026-08-03)
  - [~] **Adım 3 — Yetkili canlı doğrulama:** V1 ground-truth harness eklendi
        (`cmd/embra-validate`, `scripts/validate-coverage.sh`): dokuz güvenli
        senaryoda gerçek syscall return/errno → ham event PID/type/qualifier/
        outcome/fp karşılaştırması. Saf matcher testli ve probe ground-truth
        üretimi yerelde doğrulandı; çalışan EMBRA ile canlı rapor bekliyor.
        Sonraki: kmod/bpf güvenli fixture, detector TP/FP matrisi, 2-3 kernel/
        distro/container + yük/soak ve alarm/host-gün ölçümü. Ayrıntı:
        [`docs/VALIDATION.md`](docs/VALIDATION.md) (2026-08-03)
  - [~] **Adım 4 — Kimlik + novelty scoring (shadow→aktif):** detaylı uygulama
        sözleşmesi [`PLAN-ADIM4.md`](PLAN-ADIM4.md) — Same Page Meeting'den geçti
        (4 round, 36 bulgu çözüldü, 2026-07-14; log: SAME-PAGE-LOG.md Meeting 2).
        Rock sırası: A0✅→A1→A2→B1→B2→C→D1→D2 (E=aktivasyon, Adım 3 ölçümü sonrası):
    - [x] **Rock A0 — outcome kapsamı + success-gating** (`22f4952`): kalan
          güvenlik sınıfları (mount/ns/rawsock/memfd/unlink×4/open ailesi)
          exit-korelasyonlu outcome+errno; ABI'ye filename (48→304B, ring 2MB);
          yeni kapsam open/openat2; mass_delete yalnız başarılı sayar; correlate
          başarısız event'i zincire almaz. Canlı doğrulama restart bekliyor
    - [x] **Rock A1 — identity primitive:** `/proc/<pid>/exe` statx ile
          `dev:ino:ctime_ns@mount-ns` fingerprint; starttime doğrulamalı 8192
          generation LRU, PID-reuse ve geç-hesaplama, exec-path dev+inode TOCTOU
          kontrolü; shebang script→yorumlayıcı inode farkı meşru `unverifiable`
          olarak ayrılır. Total/verified/mismatch/unverifiable/unknown/eviction
          sayaçlarıyla oran ölçülebilir. Silinmiş binary, kernel-thread unknown,
          negatif-cache yokluğu ve yarış yolları birim+race testli;
          `/api/health.fingerprint` görünür. Tek-host canlı ölçüm: 254 exec,
          252 verified + 2 meşru shebang unverifiable, 0 mismatch/unknown;
          çok-kernel ölçümü Adım 3'te (2026-08-03)
          Uzun gözlemde görülen mismatch örneklerinin çoğunun systemd'nin
          `/proc/self/fd/N` üzerinden exec yolu olduğu ayrıştırıldı: hedef PID
          fd'si üzerinden doğrulama ve kapanmış/yeniden-kullanılmış magic-fd için
          `unverifiable` sınıflaması eklendi; gerçek fd-exec entegrasyon testi
          eşleşen ve farklı inode yollarını kapsıyor. Yeni sayaç ölçümü restart
          sonrası alınacak (2026-08-03)
    - [x] **Rock A2 — ortak pre-publish:** proc ve security ring reader tek
          `prepare()` sırasından geçer: self-suppression → conversion → generation/fp
          → enjekte dar `Scorer` callback'i. Security-before-exec geç-hesaplama,
          iki-reader self-event bastırma, filtreli-event kısa devresi ve eşzamanlı
          reader yolları race testli. Kod doğrulandı; canlı restart bekliyor
          (2026-08-03)
    - [x] **Rock B1 — bellek-içi novelty durum makinesi:** bağımsız `fpMeta` ve
          `(fp,class,qualifier)` behavior kayıtları; normatif
          disabled→error→unknown→sticky→learning→learned→novel önceliği;
          yalnız başarılı outcome için farklı generation + farklı saat kovasında
          N=2 öğrenme; 35s pending-candidate ve senkron veto; sticky davranışlar
          kalıcı novel kalır. `process_exec` fp yaşını ayrı başlatır. İlk-gün
          sticky saldırısı, tek-gözlem, korelasyon veto,
          deadline yarışı, pause/error ve eşzamanlılık testleri geçti; race ve tam
          `make check` temiz (2026-08-03)
    - [x] **Rock B2 — kalıcılık + health:** version'lı `novelty.json`; `0600`,
          `mkdirall`, tmp+fsync+rename+dizin-fsync atomik yazım; tek bounded/coalescing
          flush worker ve disk/kuyruk hatasında fail-safe `error`; bozuk dosyada
          `.corrupt-<ts>` karantinası; 4096-fp LRU ve
          `/api/health.novelty_store` bağlandı. Restart, izin, LRU,
          corrupt/reset, flush/queue hata testleri + 20 tekrarlı race koşumu ve
          tam `make check` geçti; canlı restart bekliyor (2026-08-03)
    - [x] **Rock C — saf score motoru:** `internal/score` tek normatif
          class×qualifier×context tablosu; outcome önce, novelty ±1 sonra,
          floor/cap clamp; failed sabit low, denied sınıf floor'u ve sonuç-bazlı
          sticky. 26 politika satırı × 3 outcome × 6 novelty tam kombinasyon
          testli (%92,3); execmon'daki dağınık severity kararları kaldırılıp 24
          gerçek builder mapping × 3 outcome ile bit-eşdeğer doğrulandı
          (2026-08-03)
    - [x] **Rock D1 — shadow kablolama:** main gerçek scorer'ı execmon'un ortak
          pre-publish hattına enjekte ediyor; `base_severity`, `novelty`,
          `novelty_delta`, `shadow_severity`, uygun event'te `candidate_key`
          yazılıyor, canonical severity korunuyor. Sigma kaynak candidate'ı,
          correlator tüm katkı candidate'larını `veto_keys` ile taşıyor; alert
          publisher bus'tan önce senkron veto ediyor. Scoring metadata Sigma
          taxonomy'sinden dışarıda; preserve event'ler değişmiyor; correlate ve
          respond severity-permütasyon testli. Tam `go test -race ./...`,
          `make check` ve binary build geçti; canlı restart bekliyor (2026-08-03)
    - [x] **Rock D2 — rapor + UI:** `scripts/novelty-report.sh` canonical→shadow
          severity etkisini event sınıfı/kademe/geçiş bazında, fp mismatch oranı
          ve novelty store sağlığıyla raporluyor. Ayrı yönetim paneli daha sonra
          ürün kapsamından çıkarıldı; event akış/detay novelty rozetleri kaldı.
          Frontend lint + production
          build geçti. Canlı 5dk shadow: 592 fp'de 0 mismatch, store hatasız;
          159 puanlı event'in 155'i aynı, 4 meşru bwrap `namespace/newuser`
          high→critical bulundu. Script artık uzun gözlemde 30s aralıkla kalan
          süreyi gösteriyor (2026-08-03)
    - [x] **Rock E — aktivasyon:** `EMBRA_SCORING=shadow|active` (varsayılan
          shadow); active istek 60s temiz health warming sonrası canonical
          severity'yi uygular. Zorunlu probe, kalıcı/sağlıklı novelty store,
          bus/read/decode/ring kaybı ve fp mismatch oranı kapıları eklendi;
          bozulmada oturumluk-latched shadow fallback. `legacy_severity`,
          `score_mode/state`, `/api/health.scoring`, terminal geçiş logu ve
        topbar ve event rozetlerinde durum görünür. Tam `make check`, repo race,
          frontend production ve binary build geçti. Canlı 60s warming→active
          doğrulandı (`748 total / 741 verified / 0 mismatch`, store ok);
          güvenli `unshare --user` proof'u legacy high → canonical/shadow
          critical uygulamasını gösterdi. Sekiz fallback nedeni + latch birim
          ve race testli; varsayılanı active yapma kararı Adım 3 çok-host
        kalibrasyona bağlı kalıyor (2026-08-03)
    - [x] **Novelty yönetim yüzeyi kaldırıldı:** fingerprint ve dahili shadow
          scoring korunurken davranış listesi, onay/geri-alma/reset API'leri ve
          ayrı dashboard sayfası kaldırıldı (2026-08-04)
  - [ ] **Adım 5 — Yeni probe kapsamı (iteratif):** injection yolları (process_vm_writev,
        /proc/pid/mem), IPv6, bind/listen, keyring/kexec/perf — scoring'in önkoşulu değil
- [ ] **Canlı FP kataloğu → FP-tuning rock'ı** (2026-07-12, 19 dk temiz masaüstü koşumu;
      112 alarm). Ayrı rock olarak sırası gelince düzeltilecek FP sınıfları:
  - [x] **rootkit_evasion** (1 critical, FP): host-geneli eşleşme (global stealthAt/What)
        → `map[uint32]stealthRec`, aynı-PID şartı + farklı-PID negatif + pencere-expiry
        testi (`d659654`). journald-dondurma riski kapandı. (Aynı-PID→lineage genişletmesi
        ve auto-response'u onaylı-korelasyonla sınırlama ayrı iş)
  - [x] **rawsock** (FP): `SOCK_RAW`→low, `AF_PACKET`→medium (`d6aeadf`). Canlı:
        claude(Bun)/firefox/DNS-resolver SOCK_RAW açıp HIGH alıyordu → süreç "Risk
        Skoru YÜKSEK" gösteriyordu. Gerçek çözüm Adım 4 novelty
  - [x] **sigma mkfifo ↔ p10k** (4 medium, FP): Sigma v2 **global filter** alt kümesi
        eklendi (`filter:` dokümanı hedef rule_id'lere AND'lenir; upstream'e dokunmadan
        yerel istisna). `configs/sigma/local/filter_p10k_mkfifo.yml` p10k'nın
        `/tmp/p10k.worker.*.fifo` pipe'larını iki mkfifo kuralından muaf tutuyor;
        `/tmp/*.fifo` geneli yakalanmaya devam (uçtan uca test) (`4944f58`)
  - [x] **alarm→komut zenginleştirme (UX):** Sigma alarmı artık tetikleyen exec'in
        tam komutunu (`command`) + `parent_binary`/`parent_cmdline` taşıyor —
        kısa-ömürlü süreç ölse bile detay alarmda; UI `alert.fields`'ı jenerik
        gösterdiğinden frontend değişikliği gerekmedi (`4944f58`)
  - [x] **UI tonu (UX):** `eventColor` severity-driven yapıldı — event tipi yerine
        önem rengi (low=yeşil, medium=mavi, high=turuncu, critical=kırmızı, info=nötr).
        Low rawsock artık kırmızı "kıyamet" değil. (Süreç "Risk Skoru" hesabı rawsock
        low olunca zaten düzeliyor; ayrı iş gerekmedi)
  - [x] **mount** bağlam-duyarlı severity: `/run/credentials/`+`/newroot/`+`/oldroot/`
        → low (bwrap sandbox + systemd churn); diğerleri medium. Ayrı commit
  - [x] **file_open self-flag**: `selfSuppressed`'e `pe.PID==selfPID` eklendi — EMBRA
        kendi hardening `sshd_config` okumasını artık flag'lemiyor. (QThread→`pam.d`
        gerçek watchlist read; watchlist gevşetmesi ayrı iş)
  - [x] **mass_delete FP + oto-tepki güvenliği** (canlı: Firefox "Cache2 I/O"
        thread'i 80+ cache silmesinde HIGH; AUTO_SUSPEND açık olsa tarayıcı
        donardı): ham mass_delete oto-suspend tetiklemez, tek tetikleyici
        korelasyon; yeni `data_destruction` zinciri (mass_delete + izlenen-yol
        unlink, aynı PID, 30s, iki yönlü) → critical, oto-tepkiye uygun. Kernel
        güvenlik event'leri süreç kimliği taşır (best-effort /proc: Binary +
        süreç comm'u; thread adı `thread` alanında) (`ce8f9e5`). Severity HIGH
        kalıyor — asıl çözüm Adım 4 novelty
  - [x] **event mesajları i18n (UX):** "backend veri, frontend dil" — alan
        değerleri nötr (op=unlink/rename, access=read/write..., signal alanı);
        frontend `eventMessage()` 16 tip + 7 korelasyon + oto-tepki + outcome
        için TR/EN profesyonel şablon; rozet label/desc'leri sözlükte;
        kernel-kaynaklı alarmlar da (mass_delete vb.) çevriliyor (`dc2df99`).
        Kozmetik kalıntı: alert detayında `repeat_count` ham satır görünebilir
  - [ ] sigma "Execution Of Script In Suspicious Directory" (5 medium): kendi `/tmp`
        simülasyon/script'lerimiz mi, doğrula
  - [x] baseline (101 medium) — Adım 2 emekliliğiyle kapandı (`10d8fa7`)
  - [ ] health startup/steady drop ayrımı: kümülatif drop sonsuza dek degraded bırakıyor;
        "son ölçümden delta" veya startup vs steady ayrımı raporla
- [x] Tarihsel canlı FP taraması: normal masaüstü iş yükünde eski baseline ve
      Sigma alarm oranı ölçüldü. `scripts/fp-observe.sh` süreli kaynak/kural raporu;
      ilk 5 dk koşum 121 alarm (85 Sigma, 36 baseline) üretti ancak canlı
      simülasyon koşumları aynı pencereye girdi. Sigma'nın çoğu info/low
      discovery/araç görünürlüğü; baseline'da zsh/plasmashell/codex/gitstatusd
      eksik profil gürültüsü görüldü. Rapor severity ve bilinen simülasyon
      alarmlarını artık ayrı sayıyor. Bulgular baseline alarm modelinin yukarıdaki
      yapısal emekliliğini gerekçelendirdi (2026-07-12; cleanup 2026-08-03)

### S5 · Lokal-ajan zaafını kapatma
Tespit ≠ önleme; gözlemci + kanıt aynı kutuda = tek nokta.
- [x] **Opt-in oto-tepki**: yüksek-güven sinyalinde (correlation
      zincirleri + `mass_delete`) otomatik `suspend` (SIGSTOP, geri dönülebilir)
      — "izler ve önerir" bozulmadan, kullanıcı açıkça açarsa (`EMBRA_AUTO_SUSPEND`)
      süreci dondurur, panelde resume/kill sunar. Varsayılan KAPALI; API, UI ve
      pozitif/negatif birim testleri tamamlandı (2026-07-10).
- [ ] **Bildirim / olay dışa-gönderimi** (park): generic webhook sink
      (`EMBRA_WEBHOOK_URL`), Telegram/ntfy doc örneği. Aynı zamanda çok-host
      konsolu + tamper-resistance temeli.

### S3 · Test kapsamı (çekirdeğe değen katman)
Mantık ve çekirdek algılama katmanları artık testli; aşağıdaki başlangıç açığı
sağlamlaştırma fazında kapatıldı.
- [x] `internal/collector/stats.go` — `/proc/status` parse, bozuk PPID,
      parent-child ağaç kurma ve canlı `/proc` entegrasyon testleri; %77 kapsam
      (2026-07-11)
- [x] `internal/netmon` — connect→event, tekrar sayımı, snapshot izolasyonu,
      severity + threat note/ATT&CK eşleme ve race testi; %70 kapsam (2026-07-11)
- [x] `internal/api` — threat lookup/durum, event filtreleri, store hata yolu,
      alarm temizleme, token middleware, responder ve novelty yönetim testleri
      (eski baseline handler'ları 2026-08-03'te kaldırıldı)
- [x] `internal/hardening` — SUID/SGID, SSH direktifleri, `ss` port çıktısı,
      özet ve cache parser testleri; komut/parse ayrımı + race testi; %63 kapsam
      (2026-07-11). `sshd -T` etkin-config işi Faz 4'te kalır.

### S4 · Dayanıklılık / kenar durumlar
- [x] `internal/threat/feed.go` — 429 katlanan backoff + retry bütçesi,
      kısmi sayfa/tur koruması ve cache regresyonları; %84 kapsam (2026-07-11)
- [x] dnsmon — bozuk/kesik IPv4-DNS, cevapsız sorgu, CNAME, AAAA, dedup expiry,
      publishersız DB işleme ve feed bağlamını koruma testleri; %68 kapsam
      (2026-07-11)
- [x] store/retention — birleşik filtre, since/until, varsayılan limit, yaş/satır
      budama, kapalı DB ve anomali temizleme sınır testleri; %88 kapsam
      (2026-07-11)
- [x] Event bus kayıp görünürlüğü — bloklamayan publish sırasında dolu abone
      kuyruğunda düşen teslimatlar `/api/health` üzerinden `degraded` durumuyla
      görünür (2026-07-11)
- [x] Frontend kalite kapısı — ESLint 9 + Next core-web-vitals/TypeScript config,
      build sırasında gerçek type-check (`ignoreBuildErrors` kaldırıldı), güvenli
      PostCSS override; lint/build temiz ve `npm audit` 0 bulgu (2026-07-11)
- [x] Süreç aksiyonu PID güvenliği — kill/suspend/resume ve oto-tepki hedefi
      pidfd ile sabitlenip koruma politikası aynı process üzerinde yeniden
      doğrulanır; eski kernel için kontrollü fallback, gerçek child
      SIGSTOP/SIGCONT testi (2026-07-12)
- [x] HTTP sunucu dayanıklılığı — header/read/write/idle timeout'ları eklendi;
      60 saniyelik hardening refresh için güvenli write payı ve config testi
      (2026-07-12)
- [x] Hardening tarama baskısı — eşzamanlı refresh'ler tek taramada birleşir,
      HTTP yeniden-tarama 30 saniyelik cache penceresi kullanır; periyodik tarama
      değişmez (2026-07-12)
- [x] CI kalite kapısı — push/PR üzerinde Go test+vet, eBPF clang derlemesi,
      kilitli npm kurulumu, lint, type-check ve production frontend build
      (2026-07-12). **Yeşil doğrulandı** (`e0882d2`): eBPF derleme adımı
      libbpf-dev'siz 5 koşum kırmızıydı; toolchain kurulumu eklenip canlı geçti
- [x] Graceful servis kapanışı — SIGINT/SIGTERM sonrası HTTP shutdown için
      10 saniye tanınır; main normal döner ve SQLite/eBPF/ring-buffer/DNS
      defer'leri çalışır (2026-07-12)
- [x] eBPF loader hata sınırı — memlock hazırlama hatası paket içinde süreci
      doğrudan sonlandırmak yerine bağlamlı hata olarak main'e döner; hata yolu
      kaynak sızıntısız regresyon testiyle korunur (2026-07-12)

---

## ✅ Yapıldı

### Fazlar
- **Faz 0** — Event modeli + in-process bus + SQLite timeline (retention) · `c268bf8`
- **Faz 1** — Kendi exec/exit eBPF collector'ı (execmon, CO-RE) + opsiyonel
  Tetragon adapter'ı · `ea0a0e8`
- **Faz 1.5** — Güvenlik syscall metadata + sistem telemetrisi (CPU/RAM/GPU) +
  SOC UI · `490f5f8`; sağlamlaştırma (sysinfo test %0→88, execmon %100) · `52c1e5e`
- **Faz 1.6** — Genişletilmiş collector matrisi: bpf(PROG_LOAD), setgid,
  mount/umount, unshare/setns, ham soket, unlink/rename, delete_module · `fffc6de`
- **Faz 3 iskeleti** — `internal/detect` Sigma motoru (taxonomy/rule/match/
  engine/detector), uçtan uca testli · `0633822`

### Özellik blokları
- **Sigma tespit motoru** — main.go'ya bağlı; **SigmaHQ Linux ruleset gömülü
  (133 kural)**; motor joker/null/bilinmeyen-modifier reddiyle güçlendirildi;
  field-mapping 2000-event replay ile doğrulandı; ParentImage eşlemesi tamam
- **Anomaliler UI + i18n + Ayarlar** — Sigma+statik/LOLBin birleşik panel,
  sıralanabilir kolonlar, alarm detay modal'ı, feed duraklat/filtre, TR/EN,
  Ayarlar (dil/yenileme/önem eşiği); önem eşiği varsayılanı orta+; geçmiş
  anomalileri token korumalı olarak temizleme
- **Eski Davranış profilleri (baseline)** — gürültülü syscall-set modeli emekli;
  runtime öğrenmesi, `baseline.json`, yönetim API'leri ve sayfası kaldırıldı
  (2026-08-03). Yerini executable kimlikli novelty store aldı.
- **Ham event bütünlüğü** — detector öncesindeki 60 saniyelik tekrar bastırıcı
  emekli edildi (2026-08-04). Collector'lar doğrudan canonical bus'a yazar;
  aynı parent/binary'nin farklı komutları dahil collector'ın ürettiği her ham
  olay Sigma ve korelasyona ulaşır. Tekilleştirme yalnız kayıt kaybetmeyen UI
  gruplamasında yapılabilir; invariant bus regression testiyle korunur. DNS,
  memfd ve korelasyondaki amaca özel dedup/throttle noktaları ayrıca denetlenecek.
- **Ağ & Tehdit UI** — süreç bazlı gruplama + ilk/son görülme saati;
  canlı doğrulandı (98/98 bağlantı zaman damgalı)
- **Korelasyon katmanı** (`internal/correlate`) — 6 zincir: fileless (memfd→exec,
  T1620), ters kabuk (T1059.004, "bash → nc → sh"), privesc→shell (T1068),
  rootkit+iz-temizleme (T1014), credential exfil (T1552), downloader→geçici
  payload exec (T1105); her zincir ATT&CK etiketli + pozitif/FP testli;
  systemd-executor / `sh -c "exec …"` / sudo-su FP korumaları; 2000-event replay 0 FP
- **Threat-intel feed** (`internal/threat`) — 7 kaynak, **523K IOC (~66K IP +
  ~457K domain)**: abuse.ch ThreatFox/Feodo, USOM (IP+domain, sayfalı,
  429 backoff), Emerging Threats, CINS, blocklist.de; disk cache (sayaçlar
  dahil); güven→durum eşlemesi; Tehdit İstihbaratı sekmesi + lokal lookup;
  canlı doğrulandı (523K yüklendi)
- **DNS görünürlüğü** (`internal/dnsmon`) — AF_PACKET/cBPF ile UDP/53 dinleme,
  domain IOC lokal eşleştirme → `dns_query` event + çözümlenen IP işaretleme;
  canlı doğrulandı (`dig` → event + IP flag)
- **False positive azaltma** — başlangıç execve indirimi (launch execve yasaklı
  sayılmaz); panel varsayılan eşiği orta+; curl indir-çalıştır yaşam-boyu
  syscall kümesinden sıralı korelasyona taşındı

---

## ❄️ Donduruldu — Yeni yüzey (sağlamlaştırma sonrası)

Bu maddeler **bilinçli beklemede**. Sağlamlaştırma fazı kapanmadan başlanmaz.

- **Faz 4 — Hardening** (harun-main üstüne): ssh/sysctl/suid/mounts/auth
  modülleri, Wazuh SCA-uyumlu check formatı, Lynis-vari skor. *(`internal/
  hardening` kısmen var — SysWard mirası, S3'te gözden geçirilecek)*
- **Faz 1.7 adayı — rootkit/entegrite tarayıcısı**: gizli kernel modülü,
  hooked syscall/seq_ops; periyodik kernel-state taraması
- **VirusTotal isteğe bağlı zenginleştirme**: analist bir IP'ye tıklayınca
  token korumalı tek sorgu (feed değil; kota 4/dk feed'e uymaz)
- **Faz 5 — Content updater**: sürümlü içerik deposu, Sigma ruleset offline
  teslimi, mevcut yedi threat-intel kaynağının snapshot'ı; FireHOL/CIDR kapsam dışı
- **Faz 6 — UI/operasyon**: polling→SSE, korelasyon zinciri görselleştirme,
  merkezi modda çoklu-host
- **Ertelenmiş collector işleri**: bind/listen (gelen bağlantı, sockaddr parse),
  mprotect(PROT_EXEC)/W^X, binary SHA-256 (hash-intel), LSM hook'ları (BPF_LSM)
- **UX istekleri**: kernel akışı daha anlaşılır; Wireshark-vari yakalama +
  import; süreç metadata zenginleştirme (anomali incelemesi için); gözlem
  sinyallerine kaynak/teknik bazlı filtre
- **Kural kapsamı büyütme**: auditd/execve kurallarını a0..aN sentezle eşle
  (~30-40 kural), builtin için syslog collector'ı, kendi Sigma kurallarımız
- sigma-go'ya geçiş (tam spec: base64/cidr/aggregation gerekirse)
- i18n genişletme: DE/FR/RU; event tip açıklamaları (tooltip) sözlüğe taşınmadı

---

## 📌 Notlar / teknik borç

- eBPF/backend değişiminden sonra `./build.sh` + **sudo restart** şart; web
  statik export'u restart istemez (diskten sunulur).
- Yeni tracepoint'ler opsiyonel (çekirdek desteklemezse sessizce atlanır).
- `internal/threat`, `internal/netmon`, `internal/hardening` SysWard'dan miras;
  hardening S3'te elden geçirilecek.
