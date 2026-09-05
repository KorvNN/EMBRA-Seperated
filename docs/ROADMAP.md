# EMBRA Yol Haritası

> Son güncelleme: 2026-08-08
>
> **❄️ Yeni yüzey donduruldu (2026-07-10).** Faz 0–3 + korelasyon + threat-intel
> (domain IOC dahil) + DNS görünürlüğü kuruldu. Bundan sonra yeni faz **açılmadan**
> önce bir **Sağlamlaştırma Fazı** işler: tespit kalitesini ölçme, çekirdeğe değen
> katmanı test altına alma, bilinen FP'leri kökten kapatma. Faz 4 (Hardening) dahil
> yeni yüzey bu faz kapanana dek beklemede. Kısa iş listesi: [`KANBAN.md`](../KANBAN.md).

## Vizyon

EMBRA, Linux için **runtime observability + sistem sıkılaştırma (posture)** aracıdır:
canlı davranış izleme (process/syscall/ağ) ile statik config denetimini tek üründe,
tek arayüzde birleştirir ve sıkılaştırma önerileri verir.

## Temel İlkeler

1. **Kendi hafif collector'ımız birincil; harici ajanlar opsiyonel.**
   *(Pivot — 2026-07: başta "kendi collector yazma, Tetragon/Falco ingest et" planlanmıştı;
   standalone modda tek binary + harici ajan gerektirmeme hedefi ağır bastığı için kendi eBPF
   collector'ımızı birincil yaptık.)* CO-RE tabanlı kendi eBPF collector'ımız
   (`internal/collector/execmon` + `bpf/`) exec/exit soyağacını ve güvenlik açısından
   kritik syscall metadata'sını (openat, ptrace, setuid ailesi, kmod, memfd) doğrudan
   toplar; hiçbir harici ajan **gerekmez**. Tetragon **opsiyonel
   zenginleştirmedir**: kuruluysa `internal/collector/tetragon` JSON export
   event'lerini bizim modelimize çevirir. Falco/Tracee/Kunai yalnız tespit fikri
   kaynağıdır; kodları repoya kopyalanmaz ve binary'leri gömülmez.
   Yüksek-frekanslı syscall sayacı bilinçli olarak yalnız sayar; metadata yalnız
   düşük-frekanslı, güvenlik-ilgili syscall'lar için özel tracepoint'lerle yakalanır
   (Tetragon'un jenerik sayaç yerine kprobe kullanması gibi).
2. **Tek kural formatı: Sigma (satıcı-bağımsız açık standart).** Motor YALNIZ
   Sigma parse eder; bugün `internal/detect` içindeki testli alt-küme değerlendirici
   kullanılır, ihtiyaç oluşursa aynı arayüz arkasında sigma-go'ya geçilir. Sebep — bağımlılık tek tip
   değildir: Sigma çok-satıcılı topluluk standardıdır (kendimiz de kural
   yazarız), Falco'nun koşul dili ise tek projenin iç DSL'idir. Falco DSL'ine
   parser yazmak, kaçtığımız satıcı bağımlılığını runtime'dan parse-time'a taşır
   ve motoru o projenin gramerine kilitler (İlke 3 ihlali). Bu yüzden **Falco
   parser'ı YAZILMAZ.** Falco/Tracee/Kunai **fikir kaynağıdır**: kodladıkları
   TTP'yi Sigma-native karşılığından (SigmaHQ Linux ruleset) alır, karşılığı
   yoksa mantığı kendi Sigma kuralımıza/korelasyonumuza yazarız — formatı değil,
   fikri devralırız. Kendi kural dili icat edilmez; katma değer korelasyon +
   sunum + posture katmanındadır.
3. **Motor ≠ İçerik.** EMBRA binary'si seyrek güncellenir; kurallar/feed'ler/policy'ler
   kendi kadanslarında akar (content updater, Faz 5). Tespit içeriği otomatik
   güncellenebilir; **enforcement içeriği asla otomatik güncellenmez** (pin + elle onay).
4. **Modüler dağıtım.** Mevcut ürün **standalone** çalışır (tek makine, gömülü
   SQLite, tek binary). Gelecekteki **merkezi** modda agent'lar event'leri ana
   sunucuya yollar; merkez feed/kural güncellemelerini tek noktadan indirip
   dağıtır ve agent'lar internete çıkmaz.
   Bu yüzden store bir interface'tir; SQLite referans backend'dir, merkez tarafına
   ClickHouse/Postgres aynı interface arkasına eklenebilir.
5. **EMBRA izler ve önerir.** Hardening taraması sistemi değiştirmez. Kullanıcı
   onaylı kill/suspend ve varsayılan-kapalı oto-tepki bunun açık, denetlenebilir
   istisnalarıdır. Remediation ayrı katmandır (harun-main bundle'ı); hardening
   bulguları öneri + ilgili harun fazına referans taşır.
6. **Lisans disiplini.** Runtime bağımlılığı = yükümlülük yok. Kod/kural kopyalanırsa
   ilgili lisans şartı uygulanır (Apache/MIT: notice korunur; Sigma: author alanı
   korunur). GPL'li projelerden (Kunai, Wazuh) kod kopyalanmaz — yalnız çıktı/format
   kullanılır. `THIRD_PARTY_LICENSES` dosyası entegrasyonlarla birlikte büyür.

## Fazlar

### Faz 0 — Omurga: Event modeli + SQLite timeline  ✅ *(bitti — `c268bf8`)*
- `internal/event/` — tüm kaynakların normalize edildiği ortak `Event` tipi
- `internal/bus/` — in-process pub/sub (collector'lar yazar; store/korelasyon okur)
- `internal/store/` — `Store` interface + SQLite backend (`modernc.org/sqlite`, CGO'suz);
  retention (süre + satır limiti)
- netmon ve rules engine bus'a event basar; `GET /api/events` timeline sorgusu
- Kazanım: restart'a dayanıklı olay geçmişi; tak-çıkar collector zemini

### Faz 1 — Kendi exec/exit eBPF collector'ı  ✅ *(bitti — `ea0a0e8`)*
- `bpf/` + `internal/collector/execmon/` — CO-RE ile exec/exit soyağacı; binary path,
  gerçek parent zinciri, exit kodu ring buffer'dan
- `internal/collector/tetragon/` adapter **opsiyonel** olarak korundu (kuruluysa devreye girer)
- Kazanım: harici ajan olmadan binary path + gerçek exec soyağacı (standalone tek binary)

### Faz 1.5 — Güvenlik syscall metadata + sistem telemetrisi + SOC UI  ✅ *(commit'lendi)*
- eBPF güvenlik tracepoint'leri: openat (kernel-taraflı prefix filtre), ptrace, setuid
  ailesi, init/finit_module, memfd_create → userspace severity sınıflandırması
  (`secevents.go`, `watchlist.go`); tam x86-64 syscall isim tablosu
- `internal/sysinfo/` — canlı CPU/RAM/GPU (AMD sysfs + NVIDIA nvidia-smi) + termal/frekans;
  `GET /api/system`; kendi çocuk süreçlerimiz event akışından elenir
- UI: sistem kaynakları paneli (radyal göstergeler), interaktif process tree
  (kernel-thread gruplama, dondur, katla), zaman damgalı detay popup, renkli kernel
  event akışı, gerçek sinyallerden risk skoru

### Faz 1.6 — Collector matrisi v2 (genişletilmiş güvenlik syscall'ları)  ✅ *(commit'lendi)*
- Tetragon (Apache) desenleri + Falco/Tracee/Kunai (referans; Kunai GPL → yalnız
  konsept) incelenerek standalone binary'nin kapsama boşlukları kapatıldı
- 7 yeni event tipi, hepsi mevcut `procEvent`/severity mimarisine oturur:
  `bpf(PROG_LOAD)` (eBPF rootkit körleştirme), `setgid` ailesi (gid kör noktası),
  `mount/umount` (container kaçışı, /proc gizleme), `unshare/setns` (namespace
  manipülasyonu — user ns yükseltilir), `socket(RAW/PACKET)` (paket dinleyici),
  `unlink/rename` izlenen yolda (/var/log iz silme, anti-forensics),
  `delete_module` (modül kaldırma = iz silme)
- Tümü opsiyonel tracepoint (çekirdek desteklemezse sessizce atlanır);
  sınıflandırma saf fonksiyon + tablo-testli
- Bilinçli ertelenenler (richer parse / farklı faz): `bind/listen` (sockaddr
  parse — gelen bağlantı görünürlüğü), `mprotect(PROT_EXEC)`/W^X (JIT gürültüsü,
  kernel-taraflı W→X durum takibi ister), DNS parse (Kunai deseni), binary
  SHA-256 (Faz 5 threat-intel hash eşleştirmesiyle), LSM hook'ları (TOCTOU'suz
  path — CONFIG_BPF_LSM; ayrı faz)

### Faz 2 — Falco ingestion  ❌ *(iptal — 2026-07)*
- Karar: ayrı bir Falco çalıştırılmayacak; Falco'nun koşul-dili DSL'ine parser
  yazmak satıcı bağımlılığını parse-time'a taşırdı (bkz. İlke 2). Falco artık
  yalnız **fikir kaynağı**; tespit içeriği Sigma üzerinden gelir (Faz 3).
- Tetragon entegrasyonu HTTP ingest açmaz; mevcut adapter yerel JSON export
  akışını okur. Falco'ya özel bir yol açılmaz.

### Faz 3 — Korelasyon (Sigma-only motor)  🔨 *(çekirdek tamam; FP işleri sürüyor)*
Tek kural formatı Sigma (İlke 2).

**Durum:** `internal/detect` testli (taxonomy + rule + match + engine + detector)
ve **`cmd/embra/main.go`'ya BAĞLI** — açılışta `configs/sigma/` yüklenir, detector
bus'a abone olur, eşleşmeler alarm event'i olarak timeline'a düşer (uçtan uca
duman testiyle doğrulandı). **SigmaHQ Linux ruleset gömülü (2026-07-08):**
133 kural (`configs/sigma/linux*/`, DRL + attribution); motor bunun için joker
(`*`/`?`), null semantiği ve bilinmeyen-modifier reddiyle güçlendirildi;
field-mapping canlı 2000-event replay ile doğrulandı; ParentImage eşlemesi tamam.
**Korelasyon katmanı devrede:** `internal/correlate` yedi zincir
çalıştırır: memfd→exec dosyasız yürütme, ters kabuk, yetki yükseltme→shell,
rootkit yeteneği→iz temizleme, toplu silme→izlenen yol silme,
credential okuma→dış bağlantı ve
curl/wget bağlantısı→aynı parent altında geçici payload exec. Exec soyağacı
alarmda ("bash → nc → sh") biçiminde gösterilir; systemd-executor,
`sh -c "exec ..."`, meşru sudo/su ve normal curl sibling desenleri FP
testleriyle korunur. Curl yaşam-boyu syscall kuralı sıralı zincire taşınmıştır.

Bileşenler:
- **Sigma değerlendirici**: şu an gömülü alt-küme değerlendirici (`internal/detect`
  match.go); tam spec gerekirse sigma-go ile değiştirilir, `Rule`/`Engine` arayüzü sabit
- **Field-mapping / taksonomi katmanı**: bizim `Event` modelimizi (`Binary`,
  `Comm`, `PPID`, `Fields[dst_ip]`...) Sigma'nın Sysmon-türevi alan adlarına
  (`Image`, `CommandLine`, `ParentImage`, `DestinationIp`...) eşler — asıl iş
  format değil, bu eşlemedir
- **İçerik**: SigmaHQ Linux ruleset (`process_creation`, `network_connection`,
  `file_event`, `auditd`) gömülü content olarak; Faz 5 updater ile akar,
  attribution korunur. Falco/Tracee/Kunai tespitlerinden karşılığı olmayanlar
  kendi Sigma kuralımız/korelasyonumuz olarak yazılır (fikir devralınır)
- **Kendi korelasyonumuz** (Sigma'nın tek-event modelinin ötesi): exec soyağacı
  + zaman penceresi + ağ event zinciri; memfd→exec fileless ve downloader
  bağlantısı→geçici payload exec sıralı zincirleri
- Eski `comm → syscall kümesi` baseline modeli ve sonraki novelty/shadow-active
  deneyi emekli edildi; executable fingerprint yalnız olay kimliği ve bütünlük
  teşhisi için korunur

### Sağlamlaştırma Fazı — "iyi demo" → "güvenilir araç"  🎯 *(mevcut odak — 2026-07-10)*
Yeni yüzey açmadan önce mevcut yetenekleri sağlamlaştırma fazı. Gerekçe: 8 günde
genişliğine gidildi (özellik açma hızı, derinliğine kapatma hızını geçti); tespit
kalitesi başlangıçta **iddia edilmiş ama ölçülmemişti**; algılama katmanının
collector/netmon/api/hardening test açığı ve gürültülü baseline alarm modeli bu
fazda kapatıldı. Kalan iş, güncel ajanı farklı kernel/distro/container
profillerinde load + uzun soak ile ölçmektir. Saldırı simülasyonunun dört Sigma
senaryosu canlı collector → Sigma → SQLite API hattında doğrulandı.

- **Tespit kalitesi (ölçüm)**: her yeteneği bilerek tetikleyip yakalandığını **ve**
  FP üretmediğini kaydeden tekrarlanabilir simülasyon seti — korelasyon (ters kabuk,
  memfd→exec), Faz 1.6 event'leri, Sigma TTP'leri; teknik→alarm regresyon tablosu.
  *(dnsmon bu yöntemle canlı doğrulandı: `dig` → dns_query + IP flag.)*
- **Güvenilir sensör → deterministik tespit hattı** (tam plan: [`../PLAN.md`](../PLAN.md);
  Same Page Meeting 7 tur + bağımsız denetim, 2026-07-12). Ölçüm baseline'ın
  savunulamaz olduğunu gösterdi (**521 medium / 0 gerçek tehdit**: Firefox iç
  süreçleri, plasmashell, pipewire, zsh). Bağımsız denetim daha derin bir kök
  sorun buldu: en büyük risk tek eksik tespit değil, **sessiz eksik telemetri** —
  `/api/health=healthy` iken probe attach olamamış / ring-buffer dolmuş / decode
  kaybetmiş olabilir; sensörler ayrıca **entry-only** (başarısız eylem başarılı gibi
  severity alıyor). Bu yüzden sıra **önce güvenilir girdi, sonra deterministik
  severity ve tespit doğrulaması**:
  1. ✅ **Telemetri bütünlüğü** — probe manifesti/attach durumu, kernel ring-buffer
     drop + decode sayaçları; `/api/health` kernel kaybını yansıtır (canlı doğrulandı).
     Detector öncesi ortak içerik-bazlı tekrar bastırma kaldırıldı; collector'ların
     ürettiği ham olaylar doğrudan canonical bus'a gider, görsel gruplama UI'da kalır.
     DNS ve memfd collector throttle'ları ile korelasyon alarm cooldown'u da
     kaldırıldı; tekrar eden gerçek gözlemler SQLite'ta korunur, responder dedup'u
     yalnız aynı PID'ye yinelenen aksiyonu engeller.
     Açılış sayaçları ile steady artış ayrıdır: ham toplamlar korunur, yeni kayıp
     60s rolling pencerede degraded üretir ve temiz pencere sonunda health düzelir.
  2. ✅ **Eylem başarısı** — severity verilen güvenlik sınıflarında entry→exit/return-code
     + outcome (success/denied/failed); korelasyon yalnız başarılı girdiyi alır.
  3. ✅ **Baseline emekliliği** — ham-syscall alarmı ve artık tüketilmeyen
     öğrenme/store/API/UI yüzeyi kaldırıldı (521→0); runtime davranış öğrenmesi yok.
  4. 🔨 **Yetkili canlı doğrulama** — on bir güvenli sınıfta syscall
     return/errno'yu bağımsız ground truth alıp ham EMBRA event'iyle karşılaştıran
     V1 harness hazır ([`VALIDATION.md`](VALIDATION.md)). Kmod/BPF için geçersiz
     ve yükleme yapamayan negatif syscall fixture'ları eklendi; opsiyonel probe
     desteği tam health manifestinden okunup gerekçeli `skipped` raporlanır.
     Shipped Sigma + yedi korelasyon zinciri için normalize-event tabanlı 11 TP
     + 11 hedefli FP kontrat matrisi 22/22 geçiyor; bu detector regresyonudur,
     canlı collector kanıtı değildir. Soak raporu artık health sayaç farkı,
     event/s, truncation, fingerprint farkı ve alarm/host-gün üretip kayıplı
     pencereyi başarısız sayıyor. Bağımsız child PID listesini timeline recall,
     verified fingerprint ve health sayaçlarıyla karşılaştıran bounded exec-load
     validator da hazır. Çalışan ajan raporu ve 2-3 kernel/distro/container uzun
     koşumları bekliyor.
  5. ✅ **Fingerprint kimliği + statik severity** — A1 parmak-izi primitive'i
     (`device+inode+ctime_ns+mount-ns`, PID generation LRU ve TOCTOU sayaçları)
     race testli ve tek hostta 254 exec'te 0 mismatch/unknown ile canlı ölçüldü.
     İki ring reader self-suppression→conversion→fingerprint sırasını paylaşır.
     Novelty store ile shadow/active scoring deneyi ürün faydası kanıtlanmadığı
     için kod/API/UI/config/rapor yüzeyiyle tamamen emekli edildi. Severity yalnız
     statik class×qualifier×outcome tablosundan gelir.
  6. ⬜ **Yeni probe kapsamı** — injection yolları/IPv6/bind-listen/keyring iteratif.
     Statik/Sigma/korelasyon/oto-tepki etkilenmez.
  *(Canlı FP kataloğunda rootkit_evasion, rawsock, mkfifo/p10k, mount, self-flag,
  UI tonu ve alarm→komut zenginleştirme kapandı; açıklar için bkz. KANBAN.)*
- **Test kapsamı**: çekirdeğe değen katman (`collector/stats`, `netmon`, `api`,
  `hardening`) test altına alındı; eBPF loader memlock hata yolu da kontrollü
  kapanış için regresyon testine bağlandı — mantık katmanı zaten testli.
- **Dayanıklılık**: feed 429/kısmi-hata regresyonu, dnsmon kenar durumları,
  store/retention kenar testleri.
- **Lokal-ajan zaafı (S5)**: opt-in oto-tepki tamamlandı; yüksek-güven
  korelasyonlarında ve `mass_delete` sinyalinde geri döndürülebilir `SIGSTOP`
  uygular, varsayılan kapalıdır ve çalışma anında panelden yönetilir.
  Bildirim/olay dışa-gönderimi (generic webhook, Telegram/ntfy örneği)
  tamper-resistance + "panele sürekli bakma" derdini çözer; **park edildi**,
  oto-tepkiden sonra.

Çıkış ölçütü: tespit yetenekleri belgeli-tetiklenmiş regresyona bağlı, algılama
katmanı testli, **sensör telemetri bütünlüğü kanıtlı (kayıp görünür), eylem başarısı
ayrımı yapılıyor**, bilinen FP sınıfları kökten kapalı ve **en az 2-3 kernel/distro/
container profilinde yetkili canlı doğrulama** yapılmış. Durum iddiaları dürüstlük
sözlüğüne uyar (kodlandı ≠ canlı-doğrulandı ≠ çok-kernel). Bu ölçüt karşılanmadan
Faz 4'e geçilmez.

### Faz 4 — Hardening büyütmesi (harun-main üstüne)  ❄️ *(sağlamlaştırma sonrası)*
- harun-main bizim projemizdir; `conf/` dosyaları (sysctl-hardening.conf,
  suid-allowlist.txt, sshd_config.hardened) kanonik beklenen-değer kaynağıdır
- Modüller: `ssh.go` (`sshd -T` — mevcut parse bug'ını da çözer), `sysctl.go`,
  `suid.go`, `mounts.go`, `auth.go`; Lynis-vari skor
- Check formatı **Wazuh SCA YAML şemasına uyumlu** tasarlanır → CIS check
  kütüphanesi devralınabilir; osquery posture sorguları yan kaynak
- Her bulgu: öneri + "remediation: harun-main faz NN" referansı

### Faz 5 — Content Updater
- `internal/content/` + `configs/sources.yaml` manifest'i (kaynak = URL + tür +
  parser + interval + pin)
- Sürümlü depolama (`/var/lib/embra/content/<kaynak>/<sürüm>/`, atomik `current`
  symlink, rollback); doğrulama önce (checksum/imza), dry-run yükleme sonra aktivasyon
- Threat-intel ve Sigma içeriği için kaynak manifest'i; mevcut yedi feed'in
  sürümlü/offline snapshot'ı, atomik aktivasyon ve rollback. FireHOL/CIDR bilinçli
  olarak kapsamdan çıkarıldı; yeniden ekleme planlanmıyor.
- Her EMBRA release'i doğrulanmış Sigma + threat-intel içerik snapshot'ı taşır
  (offline/air-gap)

### Faz 6 — UI / operasyon
- Mevcut event akışının ötesinde gelişmiş timeline sorgusu, event drill-down ve
  korelasyon zinciri görselleştirme
- Polling yerine SSE; merkezi modda çoklu-host görünümü

## Açık Konular
- Tetragon 1.x minimum kernel (BTF) — eski Debian hedefleriyle uyum; eBPF çalışmayan
  yerde B planı: auditd + LAUREL
- Opsiyonel Tetragon ile birlikte çalışma durumunda kaynak tüketimi ölçümü
- Merkezi mod transport'u (agent → merkez): protokol/kimlik doğrulama tasarımı
- Opsiyonel Tetragon adapter'ının desteklenen export şeması ve minimum sürümü
  netleştirilecek
