# PLAN-ADIM4 — Kimlik + Novelty Scoring (detaylı uygulama tasarımı)

PLAN.md Adım 4'ün uygulama seviyesi tasarımı. PLAN.md'deki karar tablosu
(override/hard_floor/cap, ±1 kademe, clamp) normatiftir; bu belge onu koda
indirger. Amaç: **"sistemin olağan akışı haricindeki yeni çağrıyı alert et"** —
süreç adına değil, ikili kimliğine (parmak izi) göre.

## 0. Terimler
- **fp (fingerprint):** çalışan ikilinin kalıcı kimliği.
- **sınıf (class):** puanlanan güvenlik-event tipi (score whitelist).
- **qualifier:** sınıf içi kaba ayrım (ör. rawsock: SOCK_RAW|AF_PACKET).
- **novelty durumu:** `normal / novel / learning / unknown / disabled / error`.

## 1. Kimlik: parmak izi
- **Kaynak:** exec anında userspace `stat("/proc/<pid>/exe")` →
  `dev:ino:ctime-sn` + mount-ns id (`readlink /proc/<pid>/ns/mnt`).
  Magic link silinmiş ikilide de inode'a gider; ctime içerik değişimini
  (paket güncellemesi) yeni kimliğe düşürür.
- **Biçim:** `fp = "<dev>:<ino>:<ctime_unix>:<mntns>"` (string; store anahtarı).
- **Yaşam döngüsü:** execmon exec event'inde fp hesaplar, `pid → fp` cache'e
  (LRU, exit'te sil) koyar; sonraki güvenlik event'leri cache'ten okur.
  Cache-miss (exec'i kaçırdık / EMBRA sonradan başladı): tek seferlik geç
  hesaplama dener; süreç öldüyse `unknown`.
- **Görünürlük:** fp event'e `Fields["fp"]` olarak yazılır (UI/teşhis; PII yok).
- **Bilinçli sınır:** exec ile stat arası TOCTOU teorik olarak var; kabul
  edilen risk (kernel-tarafı dev/ino yakalama Adım 5+ / LSM işi).

## 2. Novelty store (internal/novelty — yeni paket)
- **Anahtar:** `(fp, class, qualifier)`. Değer: `{first_seen, count, last_seen,
  approved bool}`.
- **Durum makinesi:**
  - kayıt yok + fp'nin toplam yaşı < T_learn (varsayılan 24h) → `learning`
  - kayıt yok + fp olgun → `novel`
  - kayıt var (count ≥ 1, learned/approved) → `normal`
  - store kapalı → `disabled`; store hatası/timeout → `error`
- **Öğrenme kuralları (poisoning guard):**
  - Yalnız `outcome == success` event öğrenilir (Adım 1 semantiği).
  - **Yüksek-risk sınıflar otomatik öğrenilmez:** kmod, bpf, ptrace →
    yalnız kullanıcı onayı (`approved=true`) `normal` yapar; onaysız her
    tekrar `novel` kalır (sticky).
  - Orta/düşük sınıflar (rawsock, mount, namespace, memfd, unlink, setid,
    setgid, file_open) N=1 başarılı gözlemle öğrenilir; `learning`
    penceresinde görülenler de yazılır (pencere FP bastırır, kayıt tutar).
- **Kalıcılık:** JSON dosya (baseline store deseni: atomic write + versiyon
  alanı + bozuk dosyada sıfırdan başla + eskiyi `.bak`). Konum:
  `~/.local/state/embra/novelty.json` (root: `/var/lib/embra/`). Boyut
  sınırı: LRU ile en eski fp'ler düşer (üst sınır 4096 fp).
- **API:** `GET /api/novelty` (fp listesi + durumlar), `POST /api/novelty/approve`
  (token-korumalı; fp+class onayı), `POST /api/novelty/reset` (token-korumalı).

## 3. Scoring motoru (internal/score — yeni paket, saf fonksiyon)
- `Score(class, qualifier, ctx, noveltyState) → (severity, breakdown)`.
- PLAN.md tablosunun birebir kodu:
  ```
  r = base_risk(class); r = apply_context_overrides(r, ctx)
  floor = hard_floor(class,ctx); cap = max(class_cap(class), floor)
  d = novel:+1, normal:-1, diğerleri:0
  severity = clamp(r+d, floor, cap)
  ```
- **base_risk / cap / floor tablosu** kod içinde tek yerde (tablo-veri);
  mevcut ara-çözüm severity kuralları (rawsock SOCK_RAW=low & AF_PACKET=medium,
  mount /run/credentials|newroot|oldroot=low, denied bir-kademe-düşür +
  deniedFloor) **context kuralı olarak bu tabloya taşınır** — secevents.go'daki
  dağınık if'ler tek kaynağa iner (davranış bit-aynı kalır, tablo testiyle
  kanıtlanır).
- **breakdown** event'e yazılır: `Fields["base_severity"]`, `Fields["novelty"]`,
  (shadow'da) `Fields["shadow_severity"]`.

## 4. Kablolama (bağımlılık yönü)
- execmon **novelty/score'a import bağımlılığı almaz**: main.go construct
  ederken execmon'a `scoreFn func(ev) (*event.Event)` benzeri callback enjekte
  eder (Adım 0/1'deki wiring deseni). Callback içinde: fp lookup → novelty
  lookup (timeout 5ms; aşarsa `error` → fail-safe base_risk) → score.
- **Whitelist:** yalnız şu tipler puanlanır: file_open, ptrace, setid, setgid,
  kmod, memfd, bpf, mount, namespace, rawsock, unlink. **Preserve:**
  mass_delete, net_connect, dns_query, alert, process_exec/exit — severity'leri
  değişmez.
- **Korelasyon/respond sözleşmesi:** correlate ve respond severity'ye değil
  event TİPİNE bakar (bugünkü davranış) → scored severity onları etkilemez;
  yine de `base_severity` alanı her zaman yazılır ki analiz geriye dönük
  yapılabilsin. Bit-eşdeğerlik testi: scoring açıkken correlate/respond
  girdi-çıktıları kapalı haldekiyle aynı.

## 5. Shadow → aktif
- **Shadow (varsayılan):** severity DEĞİŞMEZ; `shadow_severity` + `novelty`
  alanları yazılır. `scripts/novelty-report.sh` timeline'dan (kaç event kaç
  kademe değişecekti, sınıf bazında) rapor üretir — Adım 3 ortamlarında ölçüm.
- **Aktivasyon kapısı:** `EMBRA_SCORING=active` + health sağlıklı (zorunlu
  probe'lar attach, ringbuf_drops==0 son X dk) değilse aktifleşmez; degraded'a
  düşerse **oturum boyunca shadow'a geri döner ve panelde görünür**.
- UI: novelty durumu event detayında rozet (yeni/öğreniliyor/normal);
  `/api/novelty` için basit panel bölümü (onay butonu, token akışı mevcut
  desenle).

## 6. Rock'lar (sıra = bağımlılık)
1. **Rock A — fingerprint:** execmon fp hesaplama + pid→fp cache + Fields["fp"].
   Proof: `go test ./internal/collector/execmon/...` (fp biçimi, cache hit/miss,
   silinmiş-binary, exit temizliği).
2. **Rock B — novelty store:** internal/novelty paketi + kalıcılık + poisoning
   kuralları + API uçları. Proof: `go test ./internal/novelty/... ./internal/api/...`
   (durum makinesi tablosu, onay akışı, bozuk dosya, LRU sınırı).
3. **Rock C — score motoru:** internal/score + mevcut ara-çözüm kurallarının
   tabloya taşınması. Proof: sınıf×novelty×context TAM kombinasyon tablo testi;
   secevents mevcut severity testleri bit-aynı geçer.
4. **Rock D — shadow kablolama:** main.go wiring + shadow alanları + rapor
   script'i + UI rozeti. Proof: uçtan uca fixture (exec→fp→novelty→shadow alan);
   correlate/respond bit-eşdeğerlik; `npx tsc && npm run lint && npm run build`.
5. **Rock E — aktivasyon (Adım 3 ölçümü sonrası, ayrı karar):** kapı + panel
   durumu. Proof: degraded→shadow düşüş testi; health kapısı regresyonu.
   **Bu rock bu planla BAŞLAMAZ** — Adım 3 FP/TP raporu ön şart.

## 7. Non-goals
- Ağ/dosya nesne yeniliği ("ilk kez şu IP'ye") — PLAN.md kapsam-dışıyla aynı.
- Kernel-tarafı (eBPF) dev/ino yakalama, build-id/içerik digest'i — Adım 5+/LSM.
- Baseline UI'ının kaldırılması (emekli ama görünür kalır).
- Container-özel kimlik zenginleştirme (mntns zaten ayırır; ötesi sonra).

## 8. Riskler / açık sorular (meeting girdisi)
- T_learn=24h ve N=1 doğru varsayılan mı? (Adım 3 ölçümü kalibre edecek.)
- fp'de ctime kullanımı: `touch` benzeri ctime değişimi kimliği sıfırlar —
  FP değil ama gereksiz yeniden-öğrenme; kabul mü, inode-gen mi?
- learning penceresinde novel event'ler tamamen sessiz mi, `learning` etiketiyle
  düşük profilde görünür mü? (öneri: görünür, severity değişmez)
- 5ms novelty timeout gerçekçi mi (disk store senkron okunmaz; bellek-içi +
  arka plan flush öneriliyor)?
