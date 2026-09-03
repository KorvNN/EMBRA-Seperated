# PLAN-ADIM4 — Kimlik + Novelty Scoring (detaylı uygulama tasarımı, rev.4)

PLAN.md Adım 4'ün uygulama seviyesi tasarımı. Amaç: **"sistemin olağan akışı
haricindeki yeni çağrıyı alert et"** — süreç adına değil, ikili kimliğine göre.
Rev.2: round-1 bulguları (20) işlendi. Rev.3: round-2 (21-29). Rev.4: round-3 (30-36) işlendi.

## 0. Terimler
- **fp (fingerprint):** çalışan ikilinin kalıcı kimliği (binaryID + contextID).
- **generation:** `(tgid, starttime)` — PID reuse'a karşı yaşam-döngüsü anahtarı.
- **sınıf (class):** puanlanan güvenlik-event tipi (score whitelist).
- **qualifier:** sınıf içi kanonik ayrım (bölüm 3'teki sözlük; düşük kardinalite).
- **novelty durumu:** `normal / novel / learning / unknown / disabled / error`.

## 1. Kimlik: parmak izi
- **binaryID:** exec anında userspace `statx("/proc/<pid>/exe")` →
  `dev:ino:ctime_ns` (nanosaniye; saniye çözünürlüğü yetmez). Magic link
  silinmiş ikilide de inode'a gider.
- **contextID:** mount-ns id (`readlink /proc/<pid>/ns/mnt`) — **ayrı alan**,
  binaryID ile birleştirilip store anahtarı olur: `fp = binaryID + "@" + mntns`.
  Container yeniden-yaratımında contextID değişir → yeniden öğrenme bilinçli
  kabul (izolasyon > süreklilik); Adım 3 ölçümü maliyeti gösterirse gevşetilir.
- **Digest/build-id:** bu adımda YOK (PLAN.md güncellendi: "opsiyonel, LSM/
  Adım 5+ işi"). ctime_ns metadata-only değişimde (chmod/touch) kimliği
  sıfırlar — bilinçli, güvenli-taraf hata; oranı shadow'da ölçülür.
- **Generation cache:** `map[tgid] → {starttime, fp}`. Exec event'inde yazılır
  (starttime `/proc/<pid>/stat` alan 22'den). Her lookup starttime'ı doğrular:
  uyuşmazsa kayıt stale → sil, geç-hesaplama dene. Exit yalnız **eşleşen
  generation'ı** siler; kaçan exit'ler için LRU üst sınırı (8192) + lookup-time
  doğrulama stale'i temizler.
- **Geç hesaplama (cache-miss):** fork-sonrası-exec'siz süreçler, EMBRA'dan
  önce başlamış süreçler: ilk güvenlik event'inde `/proc` lookup → başarılıysa
  generation-keyed cache'e YAZILIR; başarısızsa (zombie/ölü/kernel thread)
  sonuç `unknown`, **kalıcı negatif-cache YOK** (süreç canlanamaz ama event
  sırası değişebilir) ve `unknown` ASLA öğrenmez.
- **TOCTOU (exec↔stat yarışı):** tracepoint yalnız filename+PID taşır; ring
  okunana dek aynı PID yeniden exec/exit yapabilir → yanlış binary'ye
  bağlanma riski. Önlemler: (a) starttime doğrulaması re-exec'i YAKALAMAZ
  (starttime değişmez) → ek doğrulama **dev/inode üzerinden, string değil**:
  event'teki exec path **sürecin namespace görünümünden** çözülür:
  `stat("/proc/<pid>/root/<path>")` → dev:ino (çıplak `stat(path)` EMBRA'nın
  kendi mount ns'inde yanlış inode'a çözülebilir), `statx(/proc/<pid>/exe)`
  dev:ino ile karşılaştırılır. Relative path (cwd bağlamı yok) veya stat
  hatası → `unverifiable`, mismatch DEĞİL; yalnız dev:ino uyuşmazlığı
  `fp_mismatch` sayar ve fp `unknown` olur. String farkı tek başına kimliği
  geçersiz kılmaz.
  (b) shadow'da mismatch/unverifiable oranları AYRI raporlanır;
  (c) **aktivasyon şartı:** mismatch oranı eşik altında VEYA kernel-tarafı
  inode yakalama (Adım 5+/LSM) gelmiş olmalı.
- **Görünürlük:** fp event'e `Fields["fp"]` olarak yazılır (teşhis; PII yok).

## 2. Novelty store (internal/novelty — yeni paket; PLAN.md güncellendi)
- **Veri modeli (iki seviye):**
  - `fpMeta[fp] = {first_seen, last_seen}` — fp yaşı davranış kayıtlarından
    BAĞIMSIZ tutulur (ilk gözlemde yazılır; exec veya ilk güvenlik event'i).
  - `behavior[(fp, class, qualifier)] = {first_seen, last_seen, count,
    learned bool, approved bool, generations int, last_gen string,
    last_qualifying_bucket int64}` — N=2 kuralının "farklı saat kovası"
    şartı bu alandan doğrulanır (last_seen her gözlemde güncellenir,
    qualifying-bucket yalnız sayılan gözlemde).
- **Durum makinesi (normatif öncelik sırası — üstteki kazanır):**
  1. store kapalı → `disabled`
  2. store hatası / lookup başarısız → `error`
  3. fp yok (`unknown` fp) → `unknown`
  4. davranış sticky (bölüm 2.1) ve kayıt `approved` değil → `novel` (kalıcı)
  5. kayıt `approved` (kullanıcı onayı) → `normal`
  6. fp yaşı < T_learn → `learning` (learned olsa bile; pencere içinde
     delta hep 0 — "learning severity değiştirmez" kuralı önceliklidir)
  7. kayıt `learned` → `normal`
  8. aksi halde → `novel`
- **2.1 Öğrenme kuralları (poisoning guard):**
  - Yalnız `outcome == success` olan event öğrenilir. **Outcome alanı OLMAYAN
    sınıf otomatik ÖĞRENİLEMEZ** — bugün outcome yalnız ptrace/setid/setgid/
    kmod/bpf'te var; mount/namespace/rawsock/memfd/file_open/unlink entry-only.
    Bu yüzden **Rock A0 (önkoşul): kalan puanlanan sınıflara exit-korelasyonu**
    (Adım 1'in bitmemiş kısmı) bu planın parçasıdır.
  - **Sticky (onay şartı) sınıf değil SONUÇ bazlı:** context tablosundan
    hesaplanan base-sonuç `high` veya `critical` olan HER (class,qualifier,
    context) yalnız kullanıcı onayıyla `normal` olur (kmod/bpf/ptrace doğal
    olarak kapsanır; nonroot→root setid, CLONE_NEWUSER, unlink de kapsanır).
  - Medium-ve-altı sonuçlar için otomatik öğrenme: **N=2 gözlem, farklı
    process generation'larında ve farklı zaman kovalarında** (kova: 1 saat).
    İlk gözlem `candidate` yazar, ikincisi `learned=true` yapar.
  - Korelasyon zincirine girmiş veya Sigma alarmı tetiklemiş event **asla
    otomatik öğrenilmez.** Mekanizma (scorer publish-öncesi karar veremez,
    Sigma/correlate bus'ın eşzamanlı aboneleri): otomatik öğrenme yazımları
    önce **pending-candidate** olur ve korelasyon penceresi (30s) + tampon
    kadar **gecikmeli commit** edilir. **Veto anahtarı taşınır, türetilmez:**
    scorer puanladığı event'e `CandidateKey=(generation,class,qualifier)`
    yazar; correlator state kayıtları katkıda bulunan event'lerin
    CandidateKey'lerini SAKLAR ve ürettiği alarm `veto_keys` listesini taşır
    (çok-adımlı zincirde parent-generation'lı candidate + child-generation'lı
    alarm sorunu böylece çözülür); Sigma alarmı kaynak event'in
    CandidateKey'ini kopyalar. **Veto teslimi bus aboneliği DEĞİL** (bus dolu
    kanalda düşürebilir): alert publisher wrapper'ından senkron ve kayıpsız
    çağrılır. Commit anına dek veto gelmezse `learned` yazılır. (Kullanıcı
    `approve`'u vetodan muaf.)
  - `learning` penceresi (**yalnız non-sticky davranışlar için** — unapproved
    sticky her yaşta `novel`, approved her yaşta `normal` kalır): görülenler
    `candidate` olarak YAZILIR (kayıt var, learned değil) — pencere FP
    bastırmaz, yalnız novelty delta 0 yapar; event severity'si değişmeden
    görünür kalır, `novelty=learning` etiketiyle.
- **Kalıcılık (baseline deseninden DAHA sıkı — mevcut desen yetersiz bulundu):**
  şema `version` alanı; 0600 izin; parent dizin mkdirall; `tmp + fsync +
  rename`; bozuk dosya SESSİZCE boş sayılmaz → `novelty.json.corrupt-<ts>`e
  taşınır, health'te `novelty_store: corrupt` görünür, store `error` durumunda
  başlar (öğrenme durur) ve kullanıcı reset'leyene dek öyle kalır. Boyut: LRU
  4096 fp. Konum: root `/var/lib/embra/novelty.json`, değilse
  `~/.local/state/embra/`.
- **Eşzamanlılık:** lookup bellek-içi, tek RWMutex altında senkron (timeout
  YOK; 5ms bir deadline değil, gecikme SLO metriği). Disk flush arka planda
  bounded queue ile; queue dolarsa/flush hatasında health'e yansır ve durum
  `error` üretir. Event başına goroutine/timer açılmaz.
- **API:** `GET /api/novelty` (fp + davranış listesi, durumlar);
  `POST /api/novelty/approve|unapprove` **exact (fp, class, qualifier) üçlüsü**
  (token-korumalı); geniş wildcard sınıf onayı API/UI yüzeyinde yasaktır;
  `POST /api/novelty/reset` (token-korumalı; corrupt'tan çıkışın tek yolu).

## 3. Scoring motoru (internal/score — saf paket) + NORMATİF TABLO
- **İki aşamalı kontrat (sticky↔score döngüsel bağımlılığını kırar):**
  1. `score.ClassifyBase(class, qualifier, ctx, outcome) → Policy{Base,
     Floor, Cap, Sticky}` — tablodan okur; Sticky = base-sonuç high|critical.
  2. `novelty.Lookup(key, policy.Sticky) → state` — durum makinesi 2.
  3. `score.Apply(policy, state) → (severity, breakdown)`.
  Novelty paketi scoring tablosunu KOPYALAMAZ; sticky'yi parametre alır.
- **Sıra:** `base(class,qualifier,ctx)` → outcome düzeltmesi → novelty delta →
  clamp(floor, cap). `failed` outcome: sabit `low`, novelty delta UYGULANMAZ.
  `denied`: bir kademe düş + sınıf deniedFloor'u (ptrace/kmod/bpf: medium);
  novelty delta sonrası uygulanır ve cap'i aşamaz.
- **Normatif tablo** (mevcut secevents davranışı buraya taşınır; kod tek
  kaynaktan okur, secevents'teki dağınık if'ler kalkar; bit-aynılık tablo
  testiyle kanıtlanır):

| class | qualifier / context | base | floor | cap |
|---|---|---|---|---|
| ptrace | write-request (POKE*/SETREGS vb.) | critical | high | critical |
| ptrace | attach/seize (ATTACH=16, SEIZE=0x4206) | high | medium | critical |
| setid | nonroot→root | critical | high | critical |
| setid | root→root (su/sudo yeniden kurulum) | medium | low | high |
| setid | yetki bırakma | info | info | low |
| setid | diğer | low | info | medium |
| setgid | to_root (uid≠0 → gid 0) | high | medium | critical |
| setgid | reassert (root → gid 0) | low | info | medium |
| setgid | other (→ gid≠0; drop dahil) | info | info | low |
| kmod | init/finit/delete_module | high | medium | critical |
| bpf | BPF_PROG_LOAD | high | medium | critical |
| mount | sandbox-yolu (/run/credentials,/newroot,/oldroot) | low | info | medium |
| mount | diğer | medium | low | high |
| namespace | CLONE_NEWUSER içeren | high | medium | critical |
| namespace | diğer | medium | low | high |
| rawsock | SOCK_RAW | low | info | medium |
| rawsock | AF_PACKET | medium | low | high |
| unlink | izlenen yol (op=unlink|rename) | high | medium | critical |
| memfd | — | info | info | low |
| file_open | watchlist severity S (path-kuralından) | S | max(S-1, info) | min(S+1, critical) |

- **Qualifier sözlüğü (kanonik, düşük kardinalite):** ptrace: `write|attach`;
  setid: `to_root|reassert|drop|other`; setgid: `to_root|reassert|other`;
  kmod: `load|delete`; bpf: `prog_load`; mount: `sandbox|other`; namespace:
  `newuser|other`; rawsock: `sock_raw|af_packet`; unlink: `unlink|rename`;
  memfd: `-`; file_open: watchlist yol-kuralı kimliği (ör. `/etc/shadow`) —
  kardinalite watchlist boyu ile sınırlı. Tablo satırları mevcut secevents
  davranışıyla birebir eşleşir; sapma görülürse tablo değil İLAN düzeltilir.
- **breakdown** event'e yazılır: `Fields["base_severity"]` (context+outcome
  sonrası, novelty öncesi), `Fields["novelty"]`, `Fields["novelty_delta"]`,
  (shadow'da) `Fields["shadow_severity"]`. Adlandırma tek yerde sabitlenir.

## 4. Kablolama (bağımlılık yönü + yayın sözleşmesi)
- **Ortak pre-publish aşaması (Rock A2):** bugün `selfSuppressed` yalnız
  procEvent yolunda; security ring yolu bastırılMIYOR ve kimlik/cache ile
  yarışıyor — iki reader'ın publish'i tek `prepare(ev)` aşamasından geçer:
  (1) self-suppression, (2) generation-cache güncelleme/lookup + fp,
  (3) scoring callback. Bu aynı zamanda round-1 bulgu #13'ün düzeltmesidir.
- **Bağımlılık:** execmon `internal/novelty`/`internal/score`'u import ETMEZ.
  main.go şu kontratı enjekte eder:
  `type Scorer interface { Prepare(ev *event.Event, gen Generation) }`
  (execmon tarafında dar bir func alanı; novelty+score'u main bağlar).
  fp cache execmon İÇİNDE kalır (generation bilgisinin sahibi o); novelty
  lookup interface üzerinden.
- **Yayın sözleşmesi (round-1 #11 kararı — scored-copy YERİNE tek akış):**
  Bus tek pointer dağıtır; çift akış (canonical + scored kopya) store/detect/
  correlate üçgeninde iki kaynaklı karmaşa yaratır. Karar: **tek event,
  yerinde puanlama, şu üç korumayla:**
  1. `base_severity` her zaman yazılır (geriye dönük analiz);
  2. correlate/respond severity OKUMAZ (round-1'de kod doğrulandı) ve bunu
     kilitleyen regresyon testi eklenir: severity permütasyonları altında
     correlate/respond çıktısı değişmez;
  3. Sigma yüzeyi korunur: `detect.Fields()` scoring alanlarını (`fp`,
     `novelty*`, `*_severity`, `candidate_key`, `veto_keys`) `embra.*`
     eşlemesinin DIŞINDA tutar — kurallar scoring'e bağımlı hale gelemez.
  PLAN.md'deki "bit-aynı görür" ifadesi "çıktı-eşdeğerliği garanti edilir"
  olarak güncellendi.
- **Whitelist:** puanlanan tipler tablodakiler. **Preserve:** mass_delete,
  net_connect, dns_query, alert, process_exec/exit — severity değişmez
  (mass_delete Adım 4 sonrası korelasyon+novelty ile ele alınacak ayrı iş).

## 5. Shadow → aktif
- **Shadow (varsayılan):** severity DEĞİŞMEZ; `shadow_severity`+`novelty`
  alanları yazılır. `scripts/novelty-report.sh`: sınıf bazında kaç event kaç
  kademe değişecekti + `fp_mismatch` oranı + store sağlığı.
- **Aktivasyon kapısı (Rock E, opt-in):** `EMBRA_SCORING=active` + zorunlu
  probe'lar attach + kalıcı/sağlıklı novelty store + **60s temiz rolling health
  penceresi** + `fp_mismatch` eşik altı. Bus/read/decode/ring kaybı veya kapı
  bozulması halinde oturum boyu shadow fallback latch olur; restart olmadan
  yeniden active olmaz. Varsayılan hâlâ shadow'dur.
- UI: event detayında novelty rozeti (yeni/öğreniliyor/normal); `/api/novelty`
  paneli (onay butonu, mevcut token akışı).

## 6. Rock'lar (sıra = bağımlılık; her biri bağımsız shippable)
0. **Rock A0 — outcome kapsamı + korelasyon success-gating (önkoşul):**
   - Kalan puanlanan sınıflara exit-korelasyonu. **Kapsam sınıf adıyla değil
     tracepoint manifestiyle tanımlanır:** mount/umount2; unshare/setns;
     socket(AF_INET+SOCK_RAW / AF_PACKET); memfd_create; unlink/unlinkat/
     rename/renameat2; open/openat/openat2 (watchlist). Proof "entry-only
     kalan TRACEPOINT listesi boş" üzerinden yapılır.
   - **ABI genişletmesi (NORMATİF tek seçenek):** `pending_security` map
     değerine filename kopyası + `security_event` struct'ına path alanı;
     ring kapasite gözden geçirme; Go decode/routing güncellemesi.
     (Proc-ring'de-exit-yayın alternatifi ÇIKARILDI: procEvent outcome/errno
     alanı taşımıyor ve aux çiftleri bazı sınıflarda dolu — round-3 #31.)
   - **Manifest işaretleme:** her tracepoint "mevcut probe dönüşümü" veya
     "yeni kapsam" olarak etiketlenir — open/openat2 YENİ kapsamdır (bugün
     yalnız openat var), hacim/coverage etkisi ayrı değerlendirilir;
     openat2 için `open_how` flag decode testi şarttır.
   - **Korelasyon success-gating:** `outcome != success` event correlate'e
     girdi OLMAZ (PLAN.md Adım 1 şartı; bugün correlate outcome-körü —
     başarısız AF_PACKET denemesi + log unlink'i critical rootkit_evasion
     üretirdi). Gate yalnız **outcome alanı TAŞIYAN** event'lere uygulanır —
     process_exec/net_connect gibi outcome'suz meşru girdiler elenmez.
     Respond zaten yalnız korelasyon alarmıyla tetikleniyor.
   - eBPF değişimi → `go generate ./internal/ebpf/` + sudo restart.
     Proof: outcome tablo testleri; tracepoint manifesti; correlate
     success-gating pozitif/negatif testleri.
1. **Rock A1 — identity primitive:** statx fp + generation cache + doğrulama
   + `fp_mismatch` sayacı. Proof: fp biçimi, PID-reuse simülasyonu (starttime
   uyuşmazlığı), silinmiş-binary, geç-hesaplama, kernel-thread `unknown`.
2. **Rock A2 — ortak pre-publish:** iki reader tek `prepare()` yolunda;
   security-ring self-suppression düzeltmesi. Proof: self-event'ler her iki
   yoldan bastırılır; sıra-yarış testi (security önce gelir → geç-hesaplama).
   **Durum (2026-08-03):** kodlandı; dar `Scorer` kontratı enjekte edildi,
   security-before-exec + iki-reader suppression + paralel race testleri geçti.
3. **Rock B1 — novelty durum makinesi (bellek-içi):** fpMeta + behavior +
   normatif geçiş sırası + N=2/kova + sticky-sonuç kuralı. Proof: durum
   makinesi TAM tablo testi; poisoning senaryoları (ilk-24h saldırısı,
   tek-gözlem, korelasyonlu event).
   **Durum (2026-08-03):** kodlandı; process_exec'ten bağımsız fp yaşı,
   success-only N=2, gecikmeli candidate/veto ve fail-safe disabled/error
   davranışı birim + race testleriyle doğrulandı. Kalıcılık/API B2'de.
4. **Rock B2 — kalıcılık + API:** sıkı store (version/0600/fsync/corrupt-
   karantina) + `/api/novelty*` uçları + health entegrasyonu. Proof: bozuk
   dosya karantinası, restart-sonrası durum, onay akışı, LRU.
   **Durum (2026-08-03):** tamamlandı; bounded/coalescing disk worker,
   fail-safe queue/flush error, exact onay/geri alma ve reset dahil proof
   senaryoları race testli. Main varsayılan yolu root'ta
   `/var/lib/embra/novelty.json`, kullanıcıda `~/.local/state/embra/novelty.json`;
   event/scoring bağlantısı bağımlılık gereği D1'de etkinleşecek.
5. **Rock C — score motoru:** normatif tablo kodu + secevents if'lerinin
   tabloya taşınması. Proof: sınıf×qualifier×outcome×novelty TAM kombinasyon
   testi; mevcut severity testleri bit-aynı geçer.
   **Durum (2026-08-03):** tamamlandı; 26 satır × 3 outcome × 6 novelty tam
   kombinasyon ve 24 collector mapping × 3 outcome eşdeğerlik testi geçti.
6. **Rock D1 — shadow kablolama:** main wiring + shadow alanları + taxonomy
   dışlama + çıktı-eşdeğerlik regresyonları. Proof: uçtan uca fixture;
   severity-permütasyon testi; **`outcome != success ⇒ korelasyon girdisi
   değil` regresyonu** (severity-permütasyon tek başına outcome semantiğini
   korumaz — round-2 #26); `go test ./...`.
   **Durum (2026-08-03):** tamamlandı; tek-event shadow annotation,
   process_exec fp-age başlangıcı, success-only candidate, Sigma+korelasyon
   veto-key propagation ve bus-öncesi senkron veto bağlandı. Tam repo race,
   kalite ve build kapıları geçti; canlı restart/ölçüm bekliyor.
7. **Rock D2 — rapor + UI:** novelty-report.sh + rozet + novelty paneli.
   Proof: rapor örnek çıktısı; `npx tsc && npm run lint && npm run build`.
   **Durum (2026-08-03):** tamamlandı; rapor canonical→shadow kademe etkisini
   sınıf ve geçiş bazında, fp mismatch yüzdesi ve store health ile veriyor.
   Scoring Denetimi paneli exact onay/geri alma + kontrollü reset sunuyor;
   feed ve süreç event detaylarında novelty rozeti görünür. Lint/production
   build ve canlı API'ye karşı 1s script smoke testi geçti; tam shadow veri
   görünümü yeni binary restart'ından sonra doğrulanacak.
8. **Rock E — aktivasyon:** Adım 3 FP/TP ölçümü + rolling-health penceresi
   ön şart; ayrı karar noktası.
   **Durum (2026-08-03):** tamamlandı; `shadow|active`, warming, active ve
   session-latched fallback durum makinesi; legacy severity audit alanı;
   zorunlu probe/store/telemetri/fp kapıları; health API ve UI görünürlüğü
   eklendi. Tam kalite/race/build geçti; canlı 60s warming→active ve güvenli
   namespace eventinde legacy high→canonical critical uygulaması kanıtlandı.
   Çok-host ölçüm varsayılanı active yapma kararının önkoşulu olarak kalır.

## 7. Non-goals
- Ağ/dosya nesne yeniliği ("ilk kez şu IP'ye") — PLAN.md kapsam-dışı ile aynı.
- Kernel-tarafı dev/ino yakalama, build-id/digest — Adım 5+/LSM (aktivasyon
  güveni için istenirse Rock E öncesi yeniden değerlendirilir).
- Eski syscall-baseline UI/backend kaldırma (2026-08-03 tamamlandı).
- mass_delete puanlaması (preserve listesinde; ayrı iş).

## 8. Kalibrasyon parametreleri (Adım 3 ölçümü ayarlar)
- `T_learn=24h` (yalnız shadow'da anlamlı; aktif öğrenme N=2 kuralına tabi).
- Zaman kovası 1h; LRU 4096 fp; `fp_mismatch` aktivasyon eşiği (ölçümle).
