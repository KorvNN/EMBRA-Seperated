# Kurulum & Çalıştırma

Genel bakış ve özellikler için [`README.md`](../README.md)'ye bakın. Bu belge
derleme, yapılandırma ve servis kurulumunun ayrıntılarını içerir.

## Gerekenler

- **Go** (backend)
- **clang + bpftool** (eBPF programının derlenmesi)
- **Node/npm** (frontend)

`bpf/vmlinux.h` repoda gömülüdür; ayrıca üretmeniz gerekmez.

## Derleme

```bash
./build.sh          # web (frontend/out) + binary (bin/embra) birlikte
./build.sh bin      # yalnız binary
./build.sh web      # yalnız frontend
```

```bash
sudo ./bin/embra            # eBPF root ister
sudo ./bin/embra -events    # olay akışını canlı olarak terminale de basar
```

Arayüz: <http://localhost:8080>.

> EMBRA varsayılan olarak `:8080` ile tüm ağ arayüzlerini dinler. Salt-okunur
> gözlem uçları token istemediği için yalnız yerel kullanımda
> `EMBRA_ADDR=127.0.0.1:8080` önerilir. Başka bir ağa açarken firewall veya
> güvenilir bir reverse proxy ile erişimi sınırlayın.

- **eBPF veya backend değişince** `bin/embra` yeniden derlenip **sudo ile
  restart** edilmelidir.
- **Yalnız arayüz değişince** restart gerekmez; web statik export'u diskten
  sunulur.

BPF wrapper kodunu yeniden üretmek için: `go generate ./internal/ebpf/`
(clang gerektirir).

## Açılışta otomatik başlatma

eBPF sayaçları EMBRA başlayınca sıfırdan sayar; sistemi boot'tan itibaren izlemek
için EMBRA'yı servis olarak kurun. Dosyalardaki yolları kendi kurulumunuza göre
düzenleyin. Arayüzde **Ayarlar → "Açılışta otomatik başlat"** bölümü, init
sisteminize uygun komutları da gösterir.

```bash
# systemd
sudo cp packaging/embra.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now embra          # log: journalctl -u embra -f

# OpenRC
sudo cp packaging/embra.openrc /etc/init.d/embra && sudo chmod +x /etc/init.d/embra
sudo rc-update add embra default && sudo rc-service embra start

# runit
sudo cp -r packaging/runit/embra /etc/sv/ && sudo ln -s /etc/sv/embra /var/service/

# cron (evrensel)
sudo crontab -e   # → @reboot EMBRA_HOME=<repo> <repo>/bin/embra
```

## Ortam değişkenleri

| Değişken | Varsayılan | Açıklama |
|---|---|---|
| `EMBRA_ADDR` | `:8080` | HTTP dinleme adresi |
| `EMBRA_DB` | `<home>/embra.db` | SQLite timeline yolu |
| `EMBRA_HOME` | otomatik | kök dizin (configs/, frontend/out burada aranır) |
| `EMBRA_TOKEN` | oturumluk üretilir | müdahale ve alarm temizleme uçları için |
| `EMBRA_AUTO_SUSPEND` | kapalı | `1` ise yüksek-güven sinyalde (korelasyon zincirleri + `mass_delete`) süreci otomatik `SIGSTOP` ile dondurur. Geri dönülebilir — panelden **Sürdür (SIGCONT)**. Varsayılan **kapalı** ("izler ve önerir" felsefesinin opt-in istisnası) |
| `EMBRA_EVENT_LOG` | — | `1` ise `-events` ile aynı (canlı akış) |
| `EMBRA_TETRAGON_LOG` | — | opsiyonel Tetragon getevents JSON akış yolu |
| `EMBRA_ABUSECH_KEY` | — | abuse.ch Auth-Key (feed indirmesi kimlik isterse) |
| `EMBRA_THREATLIST` | — | ek zararlı IP listesi dosyası (satır başına IP) |

Eski process-adı→syscall-kümesi baseline modeli ile novelty/shadow-active deneyi
emekli edilmiştir. Runtime davranış öğrenmesi yoktur. Executable fingerprint
olay kimliği ve bütünlük teşhisi için korunur; statik process profilleri ve
LOLBin kuralları `configs/rules.yaml` içindedir.

## HTTP API

Okuma uçları:

```
GET /api/health · /api/tree · /api/connections · /api/alerts ·
    /api/events · /api/hardening · /api/system ·
    /api/threat · /api/threat/lookup?ip=… · /api/respond
```

`GET /api/health`; event bus teslimat kaybı, kernel ring-buffer drop'u,
userspace read/decode hatası ve zorunlu probe attach durumunu gösterir. Üst
seviyedeki dört sayaç ham/kümülatif toplamı korur. `telemetry` nesnesi bunları
`startup` (health yüzeyi hazır olduğunda zaten mevcut), `steady` (sonrasında
görülen toplam artış) ve `delta` (son health gözleminden sonraki artış) olarak
ayırır. Yeni kayıp veya sayaç reset'i `last_loss_at`'ten başlayan 60 saniyelik
rolling pencerede durumu `degraded` yapar; temiz pencere sonunda durum `ok`a
döner ama tarihsel toplamlar kaybolmaz. Zorunlu probe eksikliği pencere olmadan
her zaman `degraded`dır. `fingerprint` nesnesi
A1 kimlik çözümünün `total`, `verified`, `mismatch`, `unverifiable`, `unknown`
ve generation-cache `evictions` sayaçlarını taşır; bunlar sensör kimlik
bütünlüğünü ölçer ve tek başına mevcut health durumunu değiştirmez. Shebang
script ile gerçek yorumlayıcı inode'u arasındaki beklenen fark `mismatch` değil
`unverifiable` sayılır. Aynı şekilde systemd gibi `/proc/self/fd/N` veya
`/dev/fd/N` üzerinden exec yapan bileşenlerde kapanmış/yeniden kullanılmış fd
farkı da saldırı kanıtı sayılmaz; hedef PID fd'si eşleşmiyorsa `unverifiable`
olur. `probes.manifest` tüm zorunlu ve opsiyonel tracepoint'lerin attach
durumunu listeler. Event severity'si dinamik öğrenmeden değil, statik
class×qualifier×outcome politikasından gelir.

Aksiyon uçları (token korumalı — tespit davranışını değiştirir):

```
POST /api/kill · /api/suspend · /api/resume ·
     /api/alerts/clear · /api/respond/enable
```

## Test

```bash
make check                                       # backend + frontend kalite kapısı
go test ./...                                    # backend
go vet ./...                                     # Go statik analiz
(cd frontend && node_modules/.bin/tsc --noEmit)  # frontend tip kontrolü
(cd frontend && npm run lint)                    # Next/React/TypeScript lint
(cd frontend && npm run build)                   # statik üretim çıktısı
```

Gerçek syscall dönüşünü ham collector event'iyle karşılaştıran güvenli doğrulama:

```bash
./scripts/validate-coverage.sh -output artifacts/validation/local.json
```

Kapsam ve kanıt seviyeleri: [`VALIDATION.md`](VALIDATION.md).

Normal iş yükünde telemetri kaybı + FP/host-gün soak raporu:

```bash
./scripts/fp-observe.sh 3600 > artifacts/validation/soak-1h.json
```

Kontrollü exec burst'ünde bağımsız PID→timeline recall ve drop doğrulaması:

```bash
./scripts/validate-load.sh -count 1000 -concurrency 32 \
  -output artifacts/validation/load-1000.json
```

## Mimari (özet)

```
eBPF (bpf/) ─ring buffer─► collector'lar ──► event bus ──┬─► SQLite timeline
  execmon / netmon / dnsmon                              ├─► rules engine (statik/LOLBin)
                                                         ├─► detect (Sigma) + correlate
                                                         └─► HTTP API ──► Next.js UI
```

- **Ortak event modeli** (`internal/event`): her kaynak buna normalize edilir.
- **In-process pub/sub** (`internal/bus`): collector'lar yazar, aboneler okur;
  Publish bloklamaz (yavaş tüketici collector'ı durduramaz).
- **HTTP + statik UI** (`internal/api`, `cmd/embra`): `:8080`, Next.js export'unu
  `frontend/out`'tan servis eder.
