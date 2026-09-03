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
| `EMBRA_NOVELTY_STORE` | root: `/var/lib/embra/novelty.json`; kullanıcı: `~/.local/state/embra/novelty.json` | novelty öğrenme/onay store yolu; dosya `0600` ve atomik yazılır |
| `EMBRA_SCORING` | `shadow` | `shadow` gerçek severity'yi korur; `active` sağlık kapısından sonra novelty skorunu gerçek severity'ye uygular |
| `EMBRA_SCORING_HEALTH_WINDOW` | `60s` | active öncesi temiz telemetri warming penceresi (Go duration) |
| `EMBRA_SCORING_MAX_FP_MISMATCH_RATE` | `0` | active/fallback kapısındaki izin verilen fp mismatch oranı (`0..1`; varsayılan herhangi bir mismatch'te fallback) |
| `EMBRA_HOME` | otomatik | kök dizin (configs/, frontend/out burada aranır) |
| `EMBRA_TOKEN` | oturumluk üretilir | müdahale, alarm temizleme ve novelty yönetim uçları için |
| `EMBRA_AUTO_SUSPEND` | kapalı | `1` ise yüksek-güven sinyalde (korelasyon zincirleri + `mass_delete`) süreci otomatik `SIGSTOP` ile dondurur. Geri dönülebilir — panelden **Sürdür (SIGCONT)**. Varsayılan **kapalı** ("izler ve önerir" felsefesinin opt-in istisnası) |
| `EMBRA_EVENT_LOG` | — | `1` ise `-events` ile aynı (canlı akış) |
| `EMBRA_TETRAGON_LOG` | — | opsiyonel Tetragon getevents JSON akış yolu |
| `EMBRA_ABUSECH_KEY` | — | abuse.ch Auth-Key (feed indirmesi kimlik isterse) |
| `EMBRA_THREATLIST` | — | ek zararlı IP listesi dosyası (satır başına IP) |

Eski process-adı→syscall-kümesi baseline modeli emekli edilmiştir. Davranış
yeniliği `EMBRA_NOVELTY_STORE` içindeki executable fingerprint tabanlı store'da
tutulur; statik process profilleri ve LOLBin kuralları `configs/rules.yaml` içindedir.

## HTTP API

Okuma uçları:

```
GET /api/health · /api/tree · /api/connections · /api/alerts ·
    /api/events · /api/novelty · /api/hardening · /api/system ·
    /api/threat · /api/threat/lookup?ip=… · /api/respond
```

`GET /api/health`; event bus teslimat kaybı, kernel ring-buffer drop'u,
userspace read/decode hatası ve zorunlu probe attach durumunu gösterir. Bu
telemetri kayıplarından biri varsa durum `degraded` olur. `fingerprint` nesnesi
A1 kimlik çözümünün `total`, `verified`, `mismatch`, `unverifiable`, `unknown`
ve generation-cache `evictions` sayaçlarını taşır; bunlar shadow/aktivasyon
kalibrasyonu içindir ve tek başına mevcut health durumunu değiştirmez. Shebang
script ile gerçek yorumlayıcı inode'u arasındaki beklenen fark `mismatch` değil
`unverifiable` sayılır. Aynı şekilde systemd gibi `/proc/self/fd/N` veya
`/dev/fd/N` üzerinden exec yapan bileşenlerde kapanmış/yeniden kullanılmış fd
farkı da saldırı kanıtı sayılmaz; hedef PID fd'si eşleşmiyorsa `unverifiable`
olur. `novelty_store` alanı `ok`, `disabled`, `error` veya
`corrupt` değerini; `novelty` nesnesi kuyruk, flush, LRU ve kayıt sayaçlarını
taşır. `error/corrupt` genel health durumunu `degraded` yapar.
`scoring` nesnesi `requested`, `effective`, `state` (`shadow`, `warming`,
`active`, `fallback`), kalan warming süresi ve fallback nedenini taşır.
Fallback genel health'i `degraded` yapar ve oturum boyunca kilitlidir.

`GET /api/novelty`, fingerprint ve davranış kayıtlarını durumlarıyla listeler.
Bozuk store başlangıçta `.corrupt-<timestamp>` adına karantinaya alınır ve
öğrenme durur; yalnız token-korumalı novelty reset yeni, boş şema oluşturur.
Puanlanan event'ler `legacy_severity`, `base_severity`, `novelty`,
`novelty_delta`, `shadow_severity`, `score_mode` ve `score_state` taşır.
Shadow'da canonical `severity` korunur; active'de `shadow_severity` canonical
değer olur. Arayüz üst çubuğu ve **Scoring Denetimi** paneli effective modu,
warming'i veya fallback nedenini gösterir.

Aktif modu bilinçli olarak başlatmak için (`sudo` ortamı temizlediğinden `env`
aynı komutta verilmelidir):

```bash
sudo env EMBRA_SCORING=active ./bin/embra
```

Başlangıçta effective mod `shadow/warming` görünür. Varsayılan 60 saniyede
probe'lar, kalıcı novelty store, bus/read/decode/ring sayaçları ve fp mismatch
kapısı temiz kalırsa `active` olur. Sonradan bütünlük kaybı görülürse aynı
oturumda `fallback` ile shadow'a döner; sorun giderilip restart edilmeden tekrar
active olmaz.

Aksiyon uçları (token korumalı — tespit davranışını değiştirir):

```
POST /api/kill · /api/suspend · /api/resume ·
     /api/novelty/approve · /api/novelty/unapprove · /api/novelty/reset ·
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

Shadow etkisini bir gözlem penceresinde raporlamak için:

```bash
./scripts/novelty-report.sh 300
```

Çıktı event sınıfı başına legacy→shadow önem geçişlerini/kademe farklarını,
effective scoring modunu, fingerprint mismatch oranını ve novelty store
sağlığını birlikte verir. Uzun gözlemde her 30 saniyede kalan süre yazılır.

Gerçek syscall dönüşünü ham collector event'iyle karşılaştıran güvenli doğrulama:

```bash
./scripts/validate-coverage.sh -output artifacts/validation/local.json
```

Kapsam ve kanıt seviyeleri: [`VALIDATION.md`](VALIDATION.md).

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
