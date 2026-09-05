# EMBRA — İş Panosu

> Kısa durum panosu. Faz detayları ve gerekçeler: [`docs/ROADMAP.md`](docs/ROADMAP.md).
> Son güncelleme: 2026-08-08.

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
- [~] **Güvenilir sensör → deterministik tespit hattı** (tam plan: [`PLAN.md`](PLAN.md)).
      Bağımsız denetim (Codex, 2026-07-12): en büyük risk tek eksik tespit değil,
      **sessiz eksik telemetri** — `/api/health=healthy` iken probe attach olamamış
      / ring-buffer dolmuş / decode kaybetmiş olabilir; ayrıca sensörler **entry-only**
      (başarısız ptrace/setuid/mount başarılı gibi severity alıyor). Sıra: önce
      güvenilir girdi, sonra deterministik severity ve tespit doğrulaması.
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
        Profilleri UI yüzeyi kaldırıldı. Runtime davranış öğrenmesi yoktur;
        statik profil/LOLBin/Sigma/korelasyon korunuyor (2026-08-03)
  - [~] **Adım 3 — Yetkili canlı doğrulama:** V1 ground-truth harness eklendi
        (`cmd/embra-validate`, `scripts/validate-coverage.sh`): on bir güvenli
        senaryoda gerçek syscall return/errno → ham event PID/type/qualifier/
        outcome/fp karşılaştırması. Saf matcher testli ve probe ground-truth
        üretimi yerelde doğrulandı. Kmod ve BPF için hiçbir geçerli kernel
        nesnesi yüklemeyen negatif fixture eklendi; health tam probe manifesti
        sunar ve desteklenmeyen opsiyonel probe senaryosu başarı sayılmadan
        gerekçeli `skipped` raporlanır. Detector katmanında shipped Sigma ve
        yedi korelasyon zincirini kapsayan 11 TP + 11 hedefli FP korumalı,
        makinece JSON raporlanan offline kontrat matrisi eklendi; 22/22 geçti
        (`scripts/validate-detections.sh`). Bu normalize-event regresyonudur,
        canlı collector kanıtı değildir (2026-08-08). Çalışan EMBRA ile canlı
        rapor bekliyor. `fp-observe.sh` health başı/sonu sayaç farkı, event/s,
        truncation, fingerprint farkı ve actionable alarm/host-gün üreten soak
        doğrulayıcısına yükseltildi; telemetri kaybı/reset veya 5000 sınırı
        koşumu başarısız sayıyor. Mock smoke raporu temiz geçti. Ayrıca bounded
        `true` exec burst'ünde bağımsız child PID ground truth'unu timeline ve
        verified fingerprint ile karşılaştıran, aynı health kayıp kapılarını
        kullanan `validate-load.sh` eklendi; birim testli. Sonraki: gerçek ajan
        üzerinde ve 2-3 kernel/distro/container profilinde load + uzun soak.
        Ayrıntı:
        [`docs/VALIDATION.md`](docs/VALIDATION.md)
  - [x] **Adım 4 — Kimlik korundu, novelty/scoring emekli edildi:** A1
        executable fingerprint (`dev:ino:ctime_ns@mount-ns`), PID-generation LRU,
        TOCTOU doğrulaması ve `/api/health.fingerprint` sayaçları korunur. Proc ve
        security reader ortak `prepare()` hattında self-suppression → conversion
        → fingerprint sırasını kullanır. Severity yalnız statik
        class×qualifier×outcome tablosundan gelir; denied bir kademe düşer,
        failed low olur. `internal/novelty`, `internal/scoring`, kalıcı store,
        shadow/active modu, scorer callback'i, candidate/veto, health/UI alanları
        ve rapor script'i ürün faydası kanıtlanmadığı için tamamen kaldırıldı.
        Önceki tasarım ve ölçümler yalnız tarihçe olarak `PLAN-ADIM4.md` ve
        `SAME-PAGE-LOG.md` içinde emekli notuyla tutulur (2026-08-08)
  - [ ] **Adım 5 — Yeni probe kapsamı (iteratif):** injection yolları (process_vm_writev,
        /proc/pid/mem), IPv6, bind/listen, keyring/kexec/perf
- [~] **Canlı FP kataloğu → FP-tuning rock'ı** (2026-07-12, 19 dk temiz masaüstü koşumu;
      112 alarm). Ayrı rock olarak sırası gelince düzeltilecek FP sınıfları:
  - [x] **rootkit_evasion** (1 critical, FP): host-geneli eşleşme (global stealthAt/What)
        → `map[uint32]stealthRec`, aynı-PID şartı + farklı-PID negatif + pencere-expiry
        testi (`d659654`). journald-dondurma riski kapandı. (Aynı-PID→lineage genişletmesi
        ve auto-response'u onaylı-korelasyonla sınırlama ayrı iş)
  - [x] **rawsock** (FP): `SOCK_RAW`→low, `AF_PACKET`→medium (`d6aeadf`). Canlı:
        claude(Bun)/firefox/DNS-resolver SOCK_RAW açıp HIGH alıyordu → süreç "Risk
        Skoru YÜKSEK" gösteriyordu; statik ayrım gürültüyü düşürdü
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
        kalıyor; alarm için güçlü `data_destruction` zinciri gerekir
  - [x] **event mesajları i18n (UX):** "backend veri, frontend dil" — alan
        değerleri nötr (op=unlink/rename, access=read/write..., signal alanı);
        frontend `eventMessage()` 16 tip + 7 korelasyon + oto-tepki + outcome
        için TR/EN profesyonel şablon; rozet label/desc'leri sözlükte;
        kernel-kaynaklı alarmlar da (mass_delete vb.) çevriliyor (`dc2df99`).
        UI'da zaten `×N` gösterilen `repeat_count` detay alanından elendi
        (2026-08-08)
  - [x] **Sigma suspicious-directory FP:** SQLite tarihçesindeki 14 alarmın
        10'u Codex `bwrap/codex → zsh -c` environment snapshot wrapper'ı, 4'ü
        pacman `/tmp/alpm_*/.INSTALL` hook'u; eşleşmeyen 0. Rule
        `30bcce26-51c5-49f2-99c8-7b59e3af36c7` için iki bağlam da image + parent
        + çoklu command marker şartlı yerel global filtreye alındı. Sıradan
        `bwrap → zsh -c /tmp/payload.sh`, pacman-benzeri kötü yol ve yanlış parent
        pozitif kontrolleri yakalanmaya devam; shipped 133 kural/2 filtre uçtan
        uca derlenip test edildi (2026-08-08)
  - [x] baseline (101 medium) — Adım 2 emekliliğiyle kapandı (`10d8fa7`)
  - [x] **Health startup/steady drop ayrımı:** ham sayaç toplamları korunurken
        `/api/health.telemetry` içinde `startup`, `steady`, son gözlem `delta`'sı,
        `last_loss_at` ve counter-reset sayısı ayrıldı. Yeni kayıp 60s rolling
        pencerede degraded; temiz pencere sonunda recovery var, tarihsel kayıp
        gizlenmiyor. Startup, steady artış, recovery ve reset/rebase regresyon
        testli (2026-08-08)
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
      alarm temizleme, token middleware, responder, probe manifesti ve telemetri
      health testleri
      (eski baseline handler'ları 2026-08-03'te kaldırıldı)
- [x] `internal/hardening` — SUID/SGID, SSH direktifleri, `ss` port çıktısı,
      özet ve cache parser testleri; komut/parse ayrımı + race testi; %63 kapsam
      (2026-07-11). `sshd -T` etkin-config işi Faz 4'te kalır.

### S4 · Dayanıklılık / kenar durumlar
- [x] `internal/threat/feed.go` — 429 katlanan backoff + retry bütçesi,
      kısmi sayfa/tur koruması ve cache regresyonları; %84 kapsam (2026-07-11)
- [x] dnsmon — bozuk/kesik IPv4-DNS, cevapsız sorgu, CNAME, AAAA,
      publishersız DB işleme ve feed bağlamını koruma testleri; eski 2dk domain
      dedup'u kaldırıldı, her IOC gözlemi canonical event olur (2026-08-08)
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
  (2026-08-03). Runtime davranış öğrenmesi yoktur; executable fingerprint yalnız
  olay kimliği ve bütünlük teşhisi için korunur.
- **Ham event bütünlüğü** — detector öncesindeki 60 saniyelik tekrar bastırıcı
  emekli edildi (2026-08-04). Collector'lar doğrudan canonical bus'a yazar;
  aynı parent/binary'nin farklı komutları dahil collector'ın ürettiği her ham
  olay Sigma ve korelasyona ulaşır. Tekilleştirme yalnız kayıt kaybetmeyen UI
  gruplamasında yapılabilir; invariant bus regression testiyle korunur. Özel
  denetimde DNS 2dk dedup'u, memfd PID/3s throttle'ı ve korelasyon alarm
  cooldown'u da kaldırıldı (2026-08-08): her DNS/memfd gözlemi ve tamamlanan
  her yeni korelasyon zinciri saklanır. Aynı nedensel çiftin tekrar sayılmaması
  gereken zincir state'i alarm sonrası tüketilir; responder'ın tekrar SIGSTOP
  engeli yalnız aksiyon katmanında kaldı. UI backend kaydını silmeden `×N` gruplar.
- **Ağ & Tehdit UI** — süreç bazlı gruplama + ilk/son görülme saati;
  canlı doğrulandı (98/98 bağlantı zaman damgalı)
- **Korelasyon katmanı** (`internal/correlate`) — 7 zincir: fileless (memfd→exec,
  T1620), ters kabuk (T1059.004, "bash → nc → sh"), privesc→shell (T1068),
  rootkit+iz-temizleme (T1014), data destruction (T1485), credential exfil
  (T1552), downloader→geçici payload exec (T1105); her zincir ATT&CK etiketli + pozitif/FP testli;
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
