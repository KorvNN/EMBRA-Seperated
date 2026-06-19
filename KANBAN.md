# EMBRA — İş Panosu

> Kısa durum panosu. Faz detayları ve gerekçeler: [`docs/ROADMAP.md`](docs/ROADMAP.md).
> Son güncelleme: 2026-07-10.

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
- [ ] Saldırı simülasyon seti (canlı, tekrarlanabilir betik) — birim testleri var,
      canlı uçtan-uca senaryo betiği kalan iş
  - [ ] Sigma: en az 3 bilinen TTP (curl indir-çalıştır, `chmod +x`, `wget|sh`)

### S2 · FP disiplini
- [ ] **LOLBin sıralı event zinciri**: yaşam-boyu syscall kümesinden correlate
      katmanındaki sıralı zincire taşı — "curl → Download and execute" FP'sinin
      kök çözümü (1. tur yamayı kalıcılaştırır)
- [ ] Canlı FP taraması: baseline "profil dışı syscall" gürültüsü + normal
      süreç alarmları; öğrenme eşiği / bilinen-süreç muafiyeti backend ayarı
      (şimdilik yalnız UI'da gizleme var)

### S5 · Lokal-ajan zaafını kapatma (tartışıldı, karar bekliyor)
Tespit ≠ önleme; gözlemci + kanıt aynı kutuda = tek nokta. İki net sonraki adım
(ikisi de yeni yüzey — dondurulmuş fazdan sonra ya da bilinçli istisna ile):
- [ ] **Opt-in oto-tepki**: yüksek-güven sinyalinde (`mass_delete`, `cred_exfil`,
      LD_PRELOAD yazımı) otomatik `suspend` — "izler ve önerir" bozulmadan,
      kullanıcı açıkça açarsa süreci dondurup sorar. Tespiti korumaya çevirir.
- [ ] **Olay dışa-gönderimi (tamper-resistance)**: event bus'ı lokal SQLite'a ek
      olarak uzak uca (webhook/syslog) akıt — root lokal DB'yi silse bile kanıt
      dışarıda kalır. Çok-host konsolunun da temeli.

### S3 · Test kapsamı (çekirdeğe değen katman)
Mantık katmanı testli; **algılama katmanı testsiz** — güvenlik aracında risk açısından ters.
- [ ] `internal/collector/stats.go` — /proc parse + ağaç kurma testleri
- [ ] `internal/netmon` — connect→event + threat note eşleme testi
- [ ] `internal/api` — handler testleri (threat lookup, baseline, feed durumu)
- [ ] `internal/hardening` — paket gözden geçir (SysWard mirası) + test

### S4 · Dayanıklılık / kenar durumlar
- [ ] `internal/threat/feed.go` — 429 backoff + kısmi-hata regresyon testi
      (canlı USOM senkronu tekrar üretilebilir olsun)
- [ ] dnsmon sınırları doküman + bozuk paket/kesik yük testi genişlet
- [ ] store/retention davranışı (7 gün / 500K satır) kenar durum testi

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
- **Anomaliler UI + i18n + Ayarlar** — Sigma+baseline birleşik panel,
  sıralanabilir kolonlar, alarm detay modal'ı, feed duraklat/filtre, TR/EN,
  Ayarlar (dil/yenileme/önem eşiği); önem eşiği varsayılanı orta+
- **Davranış profilleri (baseline) yönetimi** — snapshot + onay + disk
  kalıcılığı + dışa/içe aktarma + motor aç/kapat + "Yeniden öğren" (reset);
  token korumalı uçlar; canlı doğrulandı
- **Gürültü bastırıcı** (`internal/noise`) — pencere içi tekrar tek satıra iner,
  sayı `suppressed` alanında; alarmlar bastırılmaz; çift-listeleme düzeltildi
- **Ağ & Tehdit UI** — süreç bazlı gruplama + ilk/son görülme saati;
  canlı doğrulandı (98/98 bağlantı zaman damgalı)
- **Korelasyon katmanı** (`internal/correlate`) — 4 zincir: fileless (memfd→exec,
  T1620), ters kabuk (T1059.004, "bash → nc → sh"), privesc→shell (T1068),
  rootkit+iz-temizleme (T1014); her zincir ATT&CK etiketli + pozitif/FP testli;
  systemd-executor / `sh -c "exec …"` / sudo-su FP korumaları; 2000-event replay 0 FP
- **Threat-intel feed** (`internal/threat`) — 7 kaynak, **523K IOC (~66K IP +
  ~457K domain)**: abuse.ch ThreatFox/Feodo, USOM (IP+domain, sayfalı,
  429 backoff), Emerging Threats, CINS, blocklist.de; disk cache (sayaçlar
  dahil); güven→durum eşlemesi; Tehdit İstihbaratı sekmesi + lokal lookup;
  canlı doğrulandı (523K yüklendi)
- **DNS görünürlüğü** (`internal/dnsmon`) — AF_PACKET/cBPF ile UDP/53 dinleme,
  domain IOC lokal eşleştirme → `dns_query` event + çözümlenen IP işaretleme;
  canlı doğrulandı (`dig` → event + IP flag)
- **False positive azaltma (1. tur)** — başlangıç execve indirimi (launch
  execve yasaklı sayılmaz); panel varsayılan eşiği orta+
  *(kök fix S2'de: LOLBin sıralı zincir)*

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
  teslimi, threat-intel snapshot
- **Faz 6 — UI/operasyon**: polling→SSE, korelasyon zinciri görselleştirme,
  merkezi modda çoklu-host
- **Ertelenmiş collector işleri**: bind/listen (gelen bağlantı, sockaddr parse),
  mprotect(PROT_EXEC)/W^X, binary SHA-256 (hash-intel), LSM hook'ları (BPF_LSM)
- **UX istekleri**: kernel akışı daha anlaşılır; Wireshark-vari yakalama +
  import; süreç metadata zenginleştirme (anomali incelemesi için); anomalilere
  etiket → etiket bazlı sekme/filtre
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
