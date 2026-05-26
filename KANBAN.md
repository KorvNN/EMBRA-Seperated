# EMBRA — İş Panosu

> Kısa durum panosu. Faz detayları ve gerekçeler: [`docs/ROADMAP.md`](docs/ROADMAP.md).
> Son güncelleme: 2026-07-08.

---

## ✅ Yapıldı

- **Faz 0** — Event modeli + in-process bus + SQLite timeline (retention) · `c268bf8`
- **Faz 1** — Kendi exec/exit eBPF collector'ı (execmon, CO-RE) + opsiyonel
  Tetragon adapter'ı · `ea0a0e8`
- **Faz 1.5** — Güvenlik syscall metadata (openat/ptrace/setuid/kmod/memfd) +
  sistem telemetrisi (CPU/RAM/GPU) + SOC UI · `490f5f8`
- **Faz 1.5 sağlamlaştırma** — sysinfo test %0→88, execmon sınıflandırma %100,
  nvidia geçişli eleme + memfd throttle, UI iyileştirmeleri · `52c1e5e`
- **Faz 1.6** — Genişletilmiş collector matrisi: bpf(PROG_LOAD), setgid ailesi,
  mount/umount, unshare/setns, ham soket, izlenen yolda unlink/rename,
  delete_module (7 yeni event) · `fffc6de`
- **Kural stratejisi kararı** — tek format Sigma; Falco parser YAZILMAZ;
  Falco/Tracee/Kunai fikir kaynağı · `9e3133d`
- **Faz 3 iskeleti** — `internal/detect` Sigma motoru (taxonomy/rule/match/
  engine/detector), uçtan uca testli · `0633822`
- **Altyapı** — `build.sh` (web+bin tek komut), README, `.gitignore` (tetragon
  gitlink takipten çıkarıldı, referans ağaçlar ignore)

## 🔨 Devam ediyor

- **Faz 3 — Sigma tespit motoru**
  - [x] `internal/detect` iskeleti + testler + örnek kural (`configs/sigma/`)
  - [x] **main.go'ya bağlandı** — `detect.LoadDir` + detector bus abonesi +
        alarmlar timeline'a düşüyor (canlıda doğrulandı: sahte ncat → high alarm)
  - [x] **Alarm görünürlüğü + feed kontrolü** — Sigma alarmları Anomaliler
        paneline birleşti (`/api/events?type=alert`, SIGMA rozeti + zaman,
        kural+PID dedup); kernel feed'e duraklat + Tümü/Önemli/Alarm filtresi +
        kalıcı alarm vurgusu
  - [x] **SigmaHQ Linux ruleset gömüldü** (2026-07-08): **133 kural**
        (process_creation/network_connection/file_event + threat-hunting)
        `configs/sigma/linux*/` altında, DRL lisansı + attribution korunarak.
        Elenen yalnız 6 (DestinationHostname/Initiated/LogonId). SigmaHQ'nun
        Linux içeriği toplamda ~214: kalan auditd(53)+builtin(22) bizde
        olmayan log kaynaklarına yazılmış
  - [x] Motor SigmaHQ için güçlendirildi: düz değerde `*`/`?` joker desteği
        (kaçış dahil), `null` (alan-yok) semantiği, bilinmeyen modifier reddi,
        LoadDir bozuk dosyayı atlar (kalanlar çalışır)
  - [x] Field-mapping canlı veriyle doğrulandı: son 2000 event replay →
        8 kural / 29 alarm (sel yok, seviyeler makul); örnek ncat kuralı
        SigmaHQ karşılığıyla çakıştığı için kaldırıldı
  - [x] `ParentImage`/`ParentCommandLine` eşlemesi: execmon exec'te
        /proc/<ppid>/exe + cmdline okur (en iyi çaba) → 11 ebeveyn-bazlı
        kural + 4 threat-hunting + 1 diğer girdi (118 → 133)
  - [ ] Kural kapsamını büyütme adayları: auditd/execve kurallarını a0..aN
        senteziyle eşlemek (~30-40 kural), builtin için syslog collector'ı
        (yeni event kaynağı), kendi Sigma kurallarımız (Falco/Tracee
        fikirlerinden — İlke 2)

- **UI: alarm görünürlüğü + i18n + ayarlar** — Anomaliler paneli (Sigma+
  baseline birleşik, sıralanabilir kolonlar, ölü süreçte aksiyon yok), feed
  duraklat/filtre, pastel severity paleti (tek kaynak), TR/EN dil altyapısı
  (`lib/i18n.tsx`), Ayarlar sayfası (dil, yenileme, baseline gizle, önem
  eşiği), İ-büyük-harf düzeltmesi, marka favicon

- **Davranış profilleri (baseline) yönetimi** — görünürlük + onay + kalıcılık:
  - [x] `Engine.BaselineSnapshot()` (öğrenme durumu/kalan süre + profiller)
        ve `Engine.Approve()` (onaylı syscall profile işlenir, alarm kesilir)
  - [x] Disk kalıcılığı (`baseline.json`): restart 30 dk öğrenmeyi sıfırlamaz,
        onaylar kalıcı; dışa/içe aktarma (replace / yalnız-yeni modları)
  - [x] Motor aç/kapat (`/api/baseline/enable`, durumu diske yazılır)
  - [x] API: GET `/api/baseline` + `/export` — POST `/approve` + `/import` +
        `/enable` (token korumalı: tespit davranışını değiştirir)
  - [x] UI: "Davranış Profilleri" sekmesi (öğrenme ilerleme barı, profil
        listesi + syscall çipleri, onaylılar yeşil, dışa/içe aktar) +
        Anomaliler'de "Profile ekle" butonu; TR terim "davranış profili"
  - [x] Ayarlar genişledi: açılış görünümü, feed satır limiti, SONLANDIR
        onayı, sekme başlığında ⚠, sunucu bölümü (motor aç/kapat)
  - [x] canlı doğrulama yapıldı (2026-07-08)

- **Gürültü bastırıcı (duplicate/tekrar eden event'ler)** — `internal/noise`:
  - [x] Canlı analizle kök neden bulundu: 2000 event'in 818'i hp-manager'ın
        2 sn'de bir spawn ettiği nvidia-smi; ayrıca aynı hedefe tekrar
        connect (systemd-resolve ×30), memfd/rawsock tekrarları
  - [x] Suppressor: pencere içinde aynı olayın (exec/exit: ebeveyn+binary;
        diğerleri: pid+mesaj) yalnız ilki geçer; tekrar sayısı sonraki geçen
        olayda `suppressed` alanı olarak taşınır, feed'de gösterilir;
        alarmlar asla bastırılmaz; ayar: rules.yaml `noise.window_seconds`
  - [x] Anomaliler çift listeleme düzeltildi (canlı motor + timeline aynı
        alarmı iki satır basıyordu)
  - [ ] canlı doğrulama (sudo restart sonrası feed yoğunluğu karşılaştır)

- **Ağ & Tehdit UI: süreç bazlı gruplama + timestamp** — bağlantılar süreç
  (pid+comm) altında gruplu, ok ile açılır/kapanır; grup satırında hedef
  sayısı, toplam connect, en kötü tehdit durumu; her bağlantıda ilk/son
  görülme saati (backend `Connection`'a `first_seen`/`last_seen` eklendi)
  - [x] canlı doğrulama: restart sonrası 98/98 bağlantı ilk/son görülme
        saatiyle geliyor

- **Korelasyon katmanı** (`internal/correlate`) — Sigma tek-event ötesi:
  - [x] memfd→exec dosyasız yürütme zinciri (critical): "memfd:" yolu tek
        başına; /proc/*/fd yolu ancak pencere içi memfd_create ile
  - [x] Ters kabuk zinciri (high): kabuk exec'i → aynı sürecin dış bağlantısı
        (bash /dev/tcp) VE dışa bağlanan ağ aracının (nc/socat/python...)
        kabuk çocuğu (nc -e); soyağacı zinciri alarm mesajında ("bash → nc → sh")
  - [x] Yanlış-pozitif korumaları canlı veriyle bulundu: systemd-executor
        (memfd "sd-executor-state" + /proc/self/fd exec), sh -c "exec node"
        (aynı PID'de görüntü değişimi), loopback muaf — 2000-event replay 0 FP
  - [x] UI: [KORELASYON] kaynak rozeti; dedup 2 dk/zincir
  - [ ] canlı doğrulama (sudo restart + sahte ters kabuk / memfd exec tetikle)
  - [ ] LOLBin sıralı event zinciri (yaşam boyu syscall kümesinden diziye)

- **Threat-intel feed** (Faz 5 öne çekildi) — `internal/threat/feed.go`:
  - [x] Binary içi updater: açılışta + 6 saatte bir abuse.ch ThreatFox
        (ip:port, ~2600 IOC) + Feodo Tracker (JSON) indirir, biçim otomatik
        algılanır, kaynaklar birleşir; kısmi hata mevcut listeyi bozmaz
  - [x] Disk cache (`threatfeed.json`, atomik yazım): restart offline başlar,
        arkada tazesi iner; gömülü liste + EMBRA_THREATLIST ayrı kaynak olarak
        korunur (feed yenilenince yalnız feed kayıtları değişir)
  - [x] Güven düzeyi eşlemesi: online C2 / confidence≥50 → malicious;
        offline / düşük güven → suspicious; not alanı malware ailesini taşır
        ve ağ tablosu + connect event mesajında görünür
  - [x] `GET /api/threat` durum ucu; ayar rules.yaml `threat_feed`
        (interval_hours, url; negatif = kapalı); Auth-Key: EMBRA_ABUSECH_KEY
  - [x] Kaynak zenginleştirme: USOM (14.891 IP, sayfalı API, kritiklik→durum),
        Emerging Threats compromised-ips (malicious), CINS Army + blocklist.de
        (suspicious, düz metin ayrıştırıcı) — toplam ~66K IP
  - [x] UI: Tehdit İstihbaratı sekmesi (durum, kaynak listesi, lokal IP sorgusu
        `GET /api/threat/lookup`) + baseline "Yeniden öğren" (token korumalı
        `POST /api/baseline/reset`) + stilli ConfirmDialog popuplar
  - [x] canlı doğrulama: restart sonrası feed 523.110 IOC (~66K IP + ~457K
        domain) yükledi
  - [x] Domain IOC + DNS görünürlüğü: USOM domain feed'i (~460K, sayfalı,
        429'a katlanan backoff) + `internal/dnsmon` — AF_PACKET/cBPF ile
        UDP/53 dinlenir, sorgulanan domain lokal eşleştirilir, eşleşme
        `dns_query` event'i üretir; çözümlenen IP'ler DB'ye işlenir (sonraki
        bağlantı PID'li işaretlenir). Sınırlar: PID'siz event, DoT/DoH ve
        IPv6 taşıyıcı görünmez
  - [x] dnsmon canlı doğrulama: `dig novikarex.capital` → kritik dns_query
        event'i + çözümlenen 188.114.96.3 malicious işaretlendi
  - [ ] VirusTotal isteğe bağlı zenginleştirme (analist tıklayınca tek IP
        sorgusu, token korumalı — feed değil; kota 4/dk zaten feed'e uymaz)

- **False positive azaltma (1. tur)** — `internal/rules/engine.go`:
  - [x] Başlangıç execve indirimi: sayaçlar PID bazlı olduğundan her süreç
        kendi launch execve'sini taşır — yasaklı/LOLBin/baseline eşleşmesinde
        execve artık ≥2 kullanımda sayılır ("curl çalıştı → Download and
        execute" FP'si kapandı)
  - [x] Anomali paneli varsayılan eşiği orta+ ("Curl Usage" gibi low Sigma
        av kuralları timeline'da kalır, panele varsayılan düşmez)
  - [ ] LOLBin kombinasyonlarını sıralı event zincirine taşı (yaşam boyu
        syscall kümesi "indir ve çalıştır"ı ifade edemiyor — correlate katmanı
        doğru yer)

## ⬜ Sıradaki (öncelikli)

- **Faz 1.6 canlı doğrulama** — yeni 7 event'i bilerek tetikleyip feed'de doğru
  tag+severity teyidi (sudo restart gerektirir): unshare --user, sahte insmod,
  /var/log altında silme, ham soket, mount denemesi
- **Faz 1.7 adayı — rootkit/entegrite tarayıcısı** (Tracee derive fikri):
  gizli kernel modülü, hooked syscall/seq_ops; periyodik kernel-state taraması

## ⬜ Backlog

kernel event akışı anlaşılır hale gelmeli

Wireshark gibi process izleme kaydetme şeyi eklenicek. çıktısını import etme de eklenir.

hardenin kısmına harun hocanın şeyi eklencek.

processlerin metadataları zenginleştirilecek. (anomali geldiğinde incelerken anlayabilmemiz lazım)

kişiselleştirilebilir monitoring için gelen anomalilere etiket ekleyip artık “genel” etiketli şey yerine sadece o etiketlenen etiket sekmesinde gözükecek şekilde ayarlanabilir eventlar.
- **Faz 4 — Hardening** (harun-main üstüne): ssh/sysctl/suid/mounts/auth
  modülleri, Wazuh SCA-uyumlu check formatı. *(Not: `internal/hardening`
  paketi kısmen var — SysWard'dan miras, gözden geçirilmeli)*
- **Faz 5 — Content updater**: sürümlü içerik deposu, threat-intel feed
  (FireHOL/abuse.ch), Sigma ruleset teslimi (offline snapshot)
- **Faz 6 — UI/operasyon**: polling→SSE, korelasyon zinciri görselleştirme,
  merkezi modda çoklu-host
- **Ertelenmiş collector işleri**: bind/listen (gelen bağlantı, sockaddr parse),
  mprotect(PROT_EXEC)/W^X, DNS parse (Kunai deseni), binary SHA-256 (Faz 5
  hash-intel ile), LSM hook'ları (CONFIG_BPF_LSM, TOCTOU'suz path)
- sigma-go'ya geçiş (tam Sigma spec: base64/cidr/aggregation gerekirse)
- **Baseline motoru gürültü ayarı (backend)**: normal sistem süreçleri
  "profil dışı syscall" alarmı üretiyor — öğrenme süresi / eşik / bilinen
  süreç muafiyeti backend'de ayarlanabilir olmalı (şimdilik UI'da gizleme
  ayarı var)
- i18n genişletme: DE/FR/RU (sözlük dosyası eklemek yeterli; AR için RTL işi
  gerekir), event tip açıklamaları (tooltip) sözlüğe taşınmadı

## 📌 Notlar / teknik borç

- `detect` main.go'ya bağlı; alarm üretmesi için binary'nin **sudo restart**
  edilmesi gerekir (bin/embra güncel derlendi).
- eBPF değişikliğinden sonra `./build.sh bin` + **sudo restart** şart; yeni
  tracepoint'ler opsiyonel (çekirdek desteklemezse sessizce atlanır).
- `internal/threat`, `internal/netmon`, `internal/hardening` SysWard'dan miras;
  roadmap fazlarına birebir oturmayabilir, bağlam için ROADMAP'e bak.
