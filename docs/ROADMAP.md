# EMBRA Yol Haritası

> Son güncelleme: 2026-07-02

## Vizyon

EMBRA, Linux için **runtime observability + sistem sıkılaştırma (posture)** aracıdır:
canlı davranış izleme (process/syscall/ağ) ile statik config denetimini tek üründe,
tek arayüzde birleştirir ve sıkılaştırma önerileri verir.

## Temel İlkeler

1. **Collector savaşına girme.** Kernel-seviyesi veri toplama (eBPF, kernel uyumluluğu,
   CO-RE) açık kaynaktan alınır: Tetragon, Falco, aday olarak Kunai. Bunlar **runtime
   bağımlılığıdır** — kaynak kodları repoya kopyalanmaz, binary'leri gömülmez; sisteme
   normal yoldan kurulur, EMBRA yalnızca arayüz sınırından (JSON export / gRPC) konuşur.
   Repodaki ince adapter'lar (`internal/collector/*`) onların event'lerini bizim
   modelimize çevirir. Upstream sürümleri pin'lenir; yükseltme = pin güncelle + test.
2. **Kural/korelasyon içeriği de açık kaynaktan.** Sigma (3000+ kural; Go için
   Sigmalite), Falco kural seti (falcoctl ile), CrowdSec senaryoları ilham/kaynak.
   Kendi kural dili icat edilmez; katma değer korelasyon + sunum katmanındadır.
3. **Motor ≠ İçerik.** EMBRA binary'si seyrek güncellenir; kurallar/feed'ler/policy'ler
   kendi kadanslarında akar (content updater, Faz 5). Tespit içeriği otomatik
   güncellenebilir; **enforcement içeriği asla otomatik güncellenmez** (pin + elle onay).
4. **Modüler dağıtım.** Aynı kod iki modda çalışır: **standalone** (tek makine, gömülü
   SQLite, tek binary) ve **merkezi** (agent'lar event'leri ana sunucuya yollar; merkez
   feed/kural güncellemelerini tek noktadan indirip dağıtır — agent'lar internete çıkmaz).
   Bu yüzden store bir interface'tir; SQLite referans backend'dir, merkez tarafına
   ClickHouse/Postgres aynı interface arkasına eklenebilir.
5. **EMBRA izler ve önerir, değiştirmez.** Remediation ayrı katmandır (harun-main
   bundle'ı); hardening bulguları öneri + ilgili harun fazına referans taşır.
6. **Lisans disiplini.** Runtime bağımlılığı = yükümlülük yok. Kod/kural kopyalanırsa
   ilgili lisans şartı uygulanır (Apache/MIT: notice korunur; Sigma: author alanı
   korunur). GPL'li projelerden (Kunai, Wazuh) kod kopyalanmaz — yalnız çıktı/format
   kullanılır. `THIRD_PARTY_LICENSES` dosyası entegrasyonlarla birlikte büyür.

## Fazlar

### Faz 0 — Omurga: Event modeli + SQLite timeline  *(başladı)*
- `internal/event/` — tüm kaynakların normalize edildiği ortak `Event` tipi
- `internal/bus/` — in-process pub/sub (collector'lar yazar; store/korelasyon okur)
- `internal/store/` — `Store` interface + SQLite backend (`modernc.org/sqlite`, CGO'suz);
  retention (süre + satır limiti)
- netmon ve rules engine bus'a event basar; `GET /api/events` timeline sorgusu
- Kazanım: restart'a dayanıklı olay geçmişi; tak-çıkar collector zemini

### Faz 1 — Tetragon ingestion
- Güncel Tetragon (1.x) kurulumu; JSON export tail → sonra gRPC
- `internal/collector/tetragon/` adapter: `process_exec`/`process_exit`/`process_kprobe`
- `configs/tetragon-policies/` (harun conf + topluluk politikaları)
- Kazanım: binary path + gerçek exec soyağacı + container kimliği (comm spoofing kapanır)
- Aday: **Kunai** ikinci collector olarak değerlendirilecek (tek binary, sıralı +
  korelasyonlu JSON, YARA/MISP gömülü) — standalone moda Tetragon'dan iyi oturabilir

### Faz 2 — Falco ingestion
- Falco kurulumu (apt, `falco-modern-bpf`); `json_output` + `http_output` →
  `/api/ingest/falco` (localhost/token korumalı)
- Kazanım: bakımlı topluluk kural seti sıfır kural yazmadan devralınır

### Faz 3 — Korelasyon
- Sigma kuralları + **Sigmalite** (embeddable Go değerlendirici) ilk aday
- Kendi korelasyonumuz: exec soyağacı + zaman penceresi + ağ event'i zinciri
  (LOLBin tespiti "yaşam boyu syscall kümesi"nden sıralı event zincirine evrilir)
- Baseline anahtarı comm → binary path + parent zinciri; periyodik yeniden öğrenme

### Faz 4 — Hardening büyütmesi (harun-main üstüne)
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
- Threat intel fetcher: FireHOL level1 + abuse.ch (Feodo/ThreatFox); CIDR destekli
  lookup; CrowdSec community blocklist aday
- Falco kuralları için falcoctl'e delege; her EMBRA release'i test edilmiş içerik
  snapshot'ı taşır (offline/air-gap)

### Faz 6 — UI / operasyon
- Timeline görünümü, event drill-down, korelasyon zinciri görselleştirme
- Polling yerine SSE; merkezi modda çoklu-host görünümü

## Açık Konular
- Tetragon 1.x minimum kernel (BTF) — eski Debian hedefleriyle uyum; eBPF çalışmayan
  yerde B planı: auditd + LAUREL
- Tetragon + Falco aynı hostta kaynak tüketimi ölçümü
- Merkezi mod transport'u (agent → merkez): protokol/kimlik doğrulama tasarımı
- Repodaki `tetragon/` kaynak kopyası referans amaçlı; işi bitince kaldırılacak
