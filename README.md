# EMBRA

Linux için **runtime observability + sistem sıkılaştırma (posture)** aracı.
Canlı davranış izlemeyi (process / syscall / ağ) statik config denetimiyle tek
üründe, tek arayüzde birleştirir ve sıkılaştırma önerileri verir.

EMBRA **izler ve önerir, sistemi değiştirmez.** Kendi hafif eBPF collector'ı
birincildir; harici ajanlar (Tetragon/Falco) yalnız opsiyonel zenginleştirmedir.

> **Durum (2026-07):** Collector + güvenlik telemetrisi + SOC arayüzü çalışıyor.
> Sigma tespit motoru devrede; **SigmaHQ Linux ruleset'inden 133 kural gömülü**
> (`configs/sigma/linux/`, DRL lisansı + attribution korunur).
> Kalınan yer ve yol haritası: [`docs/ROADMAP.md`](docs/ROADMAP.md) ·
> güncel iş panosu: [`KANBAN.md`](KANBAN.md).

## Ne yapar

- **Kendi eBPF collector'ı** (`bpf/` + `internal/collector/execmon`): CO-RE ile
  exec/exit soyağacı (binary path, gerçek parent zinciri) + güvenlik açısından
  kritik syscall metadata'sı — openat (hassas dosya), ptrace, setuid/setgid
  aileleri, kernel modülü yükleme/kaldırma, memfd, mount/umount, unshare/setns,
  ham soket, bpf(PROG_LOAD), izlenen yolda unlink/rename. Harici ajan gerekmez.
- **Sistem telemetrisi** (`internal/sysinfo`): canlı CPU/RAM/GPU + termal/frekans,
  süreç sayısı — hepsi `/proc` ve sysfs'ten, harici bağımlılık yok.
- **Kalıcı timeline** (`internal/store`): tüm event'ler SQLite'a (CGO'suz) yazılır,
  retention'lı; restart'a dayanıklı geçmiş.
- **SOC arayüzü** (`frontend/`, Next.js): sistem kaynakları paneli, interaktif
  process tree, renkli kernel event akışı, ağ akışı, hardening görünümü.
- **Sigma tespit motoru** (`internal/detect`): tek kural formatı Sigma;
  event'leri Sigma taksonomisine eşleyip `configs/sigma/` kurallarına karşı
  değerlendirir, eşleşmeleri alarm olarak timeline'a basar.
- **Korelasyon katmanı** (`internal/correlate`): tek-event kuralların
  göremediği çok-adımlı desenler — memfd→exec dosyasız yürütme, ters kabuk
  zinciri — zaman penceresi + süreç soyağacıyla; alarm mesajında
  "bash → nc → sh" zinciri.
- **Threat-intel feed** (`internal/threat`): 7 kaynaktan ~525K IOC (~66K IP
  + ~460K domain) — abuse.ch ThreatFox + Feodo Tracker (botnet C2), USOM
  ulusal listesi (IP + domain), Emerging Threats, CINS Army, blocklist.de.
  Binary içindeki updater açılışta + 6 saatte bir indirir, `threatfeed.json`'a
  cache'ler (offline başlar). Lookup'lar lokaldir; bağlantı hedefleri asla
  dışarı gönderilmez. Eşleşmede kaynak notu gösterilir ("ThreatFox: Cobalt
  Strike", "USOM zararlı adres"). UI'da Tehdit İstihbaratı sekmesi: feed
  durumu, kaynak dropdown'ı ve lokal IP/domain sorgusu.
- **DNS görünürlüğü** (`internal/dnsmon`): UDP/53 trafiği AF_PACKET + klasik
  BPF filtresiyle dinlenir; sorgulanan domain'ler feed'in domain IOC'leriyle
  LOKAL eşleştirilir. Zararlı domain sorgusu timeline'a `dns_query` event'i
  olarak düşer; domain'in çözdüğü IP'ler işaretlenir — o adrese bağlanan
  süreç PID'siyle yakalanır.

## Mimari

```
eBPF (bpf/) ─ring buffer─► collector'lar ──► event bus ──┬─► SQLite timeline
  execmon / netmon         (internal/collector,          ├─► rules engine (baseline)
                            internal/netmon)             ├─► detect (Sigma)
                                                         └─► HTTP API ──► Next.js UI
```

- **Ortak event modeli** (`internal/event`): her kaynak buna normalize edilir.
- **In-process pub/sub** (`internal/bus`): collector'lar yazar, aboneler okur;
  Publish bloklamaz (yavaş tüketici collector'ı durduramaz).
- **HTTP + statik UI** (`internal/api`, `cmd/embra`): `:8080`, Next.js export'unu
  `frontend/out`'tan servis eder.

## Derleme & çalıştırma

Gerekenler: Go, clang + bpftool (eBPF), Node/npm (frontend). `bpf/vmlinux.h`
repoda gömülü.

```bash
./build.sh          # web (frontend/out) + binary (bin/embra) birlikte
./build.sh bin      # yalnız binary   ·   ./build.sh web   # yalnız frontend

sudo ./bin/embra -events    # eBPF root ister; -events canlı akışı terminale basar
```

Arayüz: <http://localhost:8080>. eBPF programı değiştiyse `bin/embra`'yı yeniden
derleyip **sudo ile restart** şart.

**Frontend geliştirme** (hot-reload, statik export'u her seferinde derlemeden):

```bash
cd frontend && npm run dev     # :3000, API'yi otomatik :8080'e yönlendirir
```

BPF wrapper kodunu yeniden üret: `go generate ./internal/ebpf/` (clang gerektirir).

### Açılışta otomatik başlatma

eBPF sayaçları EMBRA başlayınca sıfırdan sayar; boot'tan itibaren izlemek
için servis olarak kur (dosyalardaki yolları kendi kurulumuna göre düzenle).
Arayüzde Ayarlar → "Açılışta otomatik başlat" bölümü aynı komutları init
sistemine göre gösterir.

```bash
# systemd (packaging/embra.service)
sudo cp packaging/embra.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now embra    # log: journalctl -u embra -f

# OpenRC (packaging/embra.openrc)
sudo cp packaging/embra.openrc /etc/init.d/embra && sudo chmod +x /etc/init.d/embra
sudo rc-update add embra default && sudo rc-service embra start

# runit (packaging/runit/embra/)
sudo cp -r packaging/runit/embra /etc/sv/ && sudo ln -s /etc/sv/embra /var/service/

# cron (evrensel): sudo crontab -e → @reboot EMBRA_HOME=<repo> <repo>/bin/embra
```

### Ortam değişkenleri

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `EMBRA_ADDR` | `:8080` | HTTP dinleme adresi |
| `EMBRA_DB` | `<home>/embra.db` | SQLite timeline yolu |
| `EMBRA_HOME` | otomatik | kök dizin (configs/, frontend/out burada aranır) |
| `EMBRA_TOKEN` | oturumluk üretilir | kill/suspend aksiyon uçları için |
| `EMBRA_EVENT_LOG` | — | `1` ise `-events` ile aynı (canlı akış) |
| `EMBRA_TETRAGON_LOG` | — | opsiyonel Tetragon getevents JSON akış yolu |
| `EMBRA_ABUSECH_KEY` | — | abuse.ch Auth-Key (feed indirmesi kimlik isterse) |
| `EMBRA_THREATLIST` | — | ek zararlı IP listesi dosyası (satır başına IP) |

## HTTP API

`GET /api/tree` · `/api/connections` · `/api/alerts` · `/api/baseline` ·
`/api/baseline/export` · `/api/events` · `/api/hardening` · `/api/system` ·
`/api/threat` · `/api/threat/lookup?ip=…`
—  `POST /api/kill` · `/api/suspend` · `/api/baseline/approve` ·
`/api/baseline/import` · `/api/baseline/enable` · `/api/baseline/reset`
(token korumalı).

## Test

```bash
go test ./...          # backend
cd frontend && node_modules/.bin/tsc --noEmit   # frontend tip kontrolü
```

## Yol haritası & tasarım ilkeleri

[`docs/ROADMAP.md`](docs/ROADMAP.md) — fazlar, tamamlanan/kalan işler ve temel
ilkeler (kendi collector birincil; tek kural formatı Sigma; motor ≠ içerik;
EMBRA izler-önerir-değiştirmez). Kısa iş panosu: [`KANBAN.md`](KANBAN.md).

## Referans projeler (kod kopyalanmaz)

Tetragon/Falco/Tracee/Kunai yalnız **desen/fikir kaynağıdır** — kural DSL'lerine
parser yazılmaz, GPL'li koddan (Kunai) kopyalanmaz. Detaylı gerekçe ROADMAP
İlke 2 & 6'da.
