# EMBRA — İş Panosu

> Kısa durum panosu. Faz detayları ve gerekçeler: [`docs/ROADMAP.md`](docs/ROADMAP.md).
> Son güncelleme: 2026-07-07.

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
  - [ ] **main.go'ya bağla** — `detect.LoadDir` + detector'ı bus'a abone et +
        alarmları timeline'a bas (motor şu an ÇALIŞMIYOR) ⬅ **sıradaki**
  - [ ] SigmaHQ Linux ruleset'i getir (process_creation/network/file_event)
  - [ ] Field-mapping'i gerçek kurallarla genişlet/doğrula

## ⬜ Sıradaki (öncelikli)

- **Faz 1.6 canlı doğrulama** — yeni 7 event'i bilerek tetikleyip feed'de doğru
  tag+severity teyidi (sudo restart gerektirir): unshare --user, sahte insmod,
  /var/log altında silme, ham soket, mount denemesi
- **Kendi korelasyon** (Sigma tek-event ötesi): exec soyağacı + zaman penceresi;
  **memfd→exec fileless zinciri**; LOLBin sıralı event zinciri
- **Faz 1.7 adayı — rootkit/entegrite tarayıcısı** (Tracee derive fikri):
  gizli kernel modülü, hooked syscall/seq_ops; periyodik kernel-state taraması

## ⬜ Backlog

kernel event akışı anlaşılır hale gelmeli

bazı eventlar farklı yerlerden izlendiği için duplicate oluyo o düzeltilecek.

gereksiz syscallar da var izlediğimiz.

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

## 📌 Notlar / teknik borç

- `detect` main.go'ya bağlanana kadar alarm üretmez — iskelet hazır, devrede değil.
- eBPF değişikliğinden sonra `./build.sh bin` + **sudo restart** şart; yeni
  tracepoint'ler opsiyonel (çekirdek desteklemezse sessizce atlanır).
- `internal/threat`, `internal/netmon`, `internal/hardening` SysWard'dan miras;
  roadmap fazlarına birebir oturmayabilir, bağlam için ROADMAP'e bak.
