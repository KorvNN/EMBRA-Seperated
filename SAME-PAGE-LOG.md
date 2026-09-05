# Same Page Meeting — Baseline demotion (S2)

> **Tarihçe notu — 2026-08-08:** Aşağıdaki novelty/shadow-active kararları
> uygulanmış, daha sonra ürün faydası ve sadelik değerlendirmesiyle tamamen
> emekli edilmiştir. Runtime'da yalnız fingerprint kimliği ve statik severity
> politikası kalır; bu dosya geçmiş tartışmayı korur.

## Round 1
### Integrator findings (Codex, verbatim)
- [FIX] PID'siz anahtar, önceki benign düşük alarmın aynı process+reason ile başlayan yeni PID'deki gerçek saldırıyı beş dakika gizlemesine izin verir -> Medium'a yükselmiş baseline alarmlarında PID'yi koruyun ve cooldown'u yalnız korelesiz low tekrarlarına uygulayın.
- [FIX] Dedup anahtarında severity bulunmadığından önce yayınlanan low alarm aynı anahtarlı sonraki medium alarmı bastırabilir -> Severity yükselişini her zaman yeni yayın sayın.
- [FIX] Aynı process adı farklı kullanıcı/container/executable örneklerini tek kimlikte birleştirerek güven sınırlarını aşar -> PID düşürülecekse anahtara en az kullanıcı ve container/exe kimliği ekleyin.
- [FIX] Reason tam sapma kümesini içerdiği için saldırgan cooldown'u kümeyi değiştirerek aşabilir -> Coalescing kimliğini kararlı process bağlamına dayandırın.
- [FIX] Süresi dolan lastBaselinePublished girdileri silinmezse sınırsız büyüyen bellek sızıntısı oluşur -> Aynı kilit altında expiry temizliği + map boyutu testi.
- [FIX] Cooldown map ancak tüm işlemler e.mu altında yapılırsa yarışsızdır; plan bunu belirtmiyor -> Kilit sahipliğini tanımla, go test -race ile eşzamanlı Evaluate testi.
- [FIX] Evaluate çağrıları serialize edilmezse duplicate publish / eski latest yazabilir -> Durum geçişini tek kritik bölümde sırala.
- [FIX] Mevcut prevKeys cooldown sonrası da bastıracağından "pencere sonrası tekrar publish" kanıtı gerçek akışta başarısız olabilir -> Baseline yayın kararını prevKeys'ten ayır.
- [KILL] Riskli-syscall kümesi bağımsız güçlü sinyal değil, aynı baseline gözleminin yeniden etiketlenmesidir; Core Focus'taki "başka güçlü sinyalle korelasyon" şartını karşılamaz -> Riskli-syscall OR yükseltmesini çıkar.
- [KILL] socket/connect gibi yaygın syscall'ları bağlamsız riskli saymak Firefox/ağ istemcisi gürültüsünü yeniden medium'a taşır -> Bağlamsız listeyi kaldır.
- [FIX] ptrace/module/bpf/mount/ns'i tek medium'da toplamak execmon'daki kullanıcı/operasyon/argüman risk ayrımını kaybeder -> Engine içinde kopya risk sınıflandırması üretme.
- [KILL] Aynı PID statik/lolbin alarmı zaten kendi alarmını yayınladığı için baseline'ı da medium yapmak kapsam artırmadan çift sinyal üretir -> Statik alarmı tek birincil bırak, baseline low kalsın.
- [FIX] Aynı-tur koşulu zamansal korelasyon değildir; kümülatif sayaçlarda eski statik hit ile yeni sapmayı nedensel gibi birleştirir -> Açık zaman penceresi gerektir yoksa yükseltme.
- [FIX] Tek örnekte sıfır TP, tüm medium baseline'ı güvenle düşürmeye yetmez; severity'ye bağlı tüketiciler etkilenebilir -> Etiketli replay ile kaçırma oranı + tüketici denetimi kabul eşiği koy.
- [FIX] latest'te low kalması "destekleyici" yapmıyor; hangi güçlü alarmı desteklediğine dair ilişki yok -> Sonucu dürüstçe "low anomaly telemetry" olarak sınırla veya ilişkilendirmeyi ayrı rock'a ertele.
- [FIX] Sabit listeyi aynalayan unit testler geçse de gerçek gürültü azalması/saldırı görünürlüğü bozuk kalabilir -> 521 benign + saldırı PID-değişimi senaryosunu replay eden davranışsal regresyon.
- [FIX] "no-impact" testi rules paketinden respond davranışını doğrulayamaz -> Bus üzerinde baseline/correlation/mass_delete geçirip yalnız son ikisinin tepki oluşturduğunu sına.
- [DEFER] Gerçek bağımsız Sigma/korelasyon/eBPF sinyallerini Engine'e bağlamak paketler-arası mimari gerektirir -> Issues List'e cross-subscriber enrichment rock'ı.
- [FIX] En basit Core-Focus uyumlu değişiklik tüm baseline'ı low bırakıp güçlü statik/hassas-event alarmlarını korumaktır; plan gereksiz escalation+cooldown ekliyor -> Bu cycle'ı demotion + güvenli low-only coalescing ile sınırla.
- VERDICT: NOT YET

### Visionary response (Fable) — user onayı bekliyor
(round 2 öncesi kullanıcıyla tartışılacak; aşağıdaki öneri.)

## Round 2 (eski "retire baseline" planı)
Codex NOT YET; escalation/coalescing çıkarılması önceki KILL'leri kapattı.
Yeni bulgular: (KILL-6) baseline alarm basmayınca approve/unapprove anlamsızlaşır;
(FIX-10) "sensör tehlikeli çağrıyı yakalıyor" iddiası fazla geniş — execmon seçilmiş
küme; process_vm_writev/keyctl/perf_event_open/kexec/chmod baseline'ın gördüğü ama
sensörün kaçırdığı sınıflar; (CLARIFY-11) coverage boşluğu ölçülmeli; kalanı test
titizliği + config/doküman deprecation.
### Visionary yanıtı
Kullanıcıyla tartışıldı: parçalı yama yerine BİRLEŞİK MODEL'e geçildi
(severity = risk × yenilik × bağlam). FIX-10 boşluğu baseline gürültüsüyle değil
sensör kapsamını tamamlayarak kapatılır (Rock 2). KILL-6 approve → profil kürasyonu
(Rock 4). Plan tamamen yeniden yazıldı (4 rock, birleşik mimari).

## Round 3 (birleşik model planı) — beklemede

## Round 3 (birleşik model) — Codex NOT YET, model onaylandı, rigor istendi
41 bulgu; yön reddi yok. Yapısal olanlar plana işlendi:
- Kimlik = device+inode+ns+start_time parmak izi (path/isim değil) → Adım 0.
- Novelty ±1 kademe, düşük-risk cap medium, kritik sınıf floor (asla düşürme),
  novelty durumları (unknown/learning/error → fail-safe base_risk).
- Poisoning: yüksek-risk otomatik öğrenilmez (onay şart); başarılı-eylem (exit rc);
  sticky pencere.
- io_uring_setup KILL → "cover" değil kör-nokta ilanı (accept); gerçek op görünürlüğü
  LSM adımı. chmod/bind best-effort/defer.
- Rock 2 = tehdit→gözlemlenebilir→hook→kapsam→boşluk matrisi, her satır cover/defer/accept.
- Fail-closed: probe durumu görünür, degraded; per-program attach izolasyonu.
- Coupling: execmon'a enjekte novelty callback (rules'a doğrudan bağımlılık yok);
  puanlanan olaylar whitelist (mass_delete/korelasyon severity değişmez).
- Feature-gate: Adım 3'e kadar severity etkisi yok; her ara commit deploy edilebilir.
### Visionary yanıtı
Hepsi kabul; plan Adım 0 + 5 adım + açık puanlama karar tablosuna yeniden yazıldı.

## Round 4 (titiz plan) — beklemede

## Round 4 — Codex NOT YET, 17 FIX (red yok), plana işlendi
- Kimlik ayrımı: kalıcı=device+inode+ns; PID+start_time yalnız yaşam-döngüsü.
- Migrasyon: eski dosya yedek + sıfırdan öğren (kırılgan dönüşüm yok).
- Atomik rollout: Adım 1–3 tek kapı, dormant iner, zorunlu probe sağlıklı+puanlama
  hazır iken atomik açılır.
- Puanlama: kesin pseudocode + context kuralları tiplenmiş (override/hard_floor/cap).
- Poisoning: otomatik olgunlaşma yalnız düşük-risk+temiz dönem; medium+ onay/benign
  provenance; başarılı-eylem tüm sınıflarda entry/exit; sınıf-bazlı sticky quarantine.
- Kapsam dürüstlüğü: yıkıcı depolama=defer (mass_delete tetiklemez); chmod=partial;
  taksonomi cover/partial/defer/accept.
- Fail-closed: zorunlu-probe kümesi; eksikse kapı KAPALI; readiness sinyalleri.
- Whitelist: exact event-type; raw_socket puanlanır ama korelasyon canonical fields
  bit-aynı; her zincir input bit-eşdeğerlik testi.

## Round 5 (titiz plan v2) — beklemede

## Round 5 (SON tur, cap) — Codex NOT YET, 9 FIX (red yok), plana işlendi
Yakınsama: tur1 fundamental → tur5 köşe-durum. Hiçbir turda yön reddi olmadı.
İşlenen 9: floor>cap ⇒ cap=max(classCap,floor); kimliğe inode-gen/ctime+digest;
readiness=attach+heartbeat/canary (gerçek-event değil); dormant/active/degraded
durum makinesi + tek-yön aktivasyon + rollback; gate-kapalı=legacy baseline sürer;
yeni profil versioned shadow store (legacy dosyaya dokunma); normatif event.Type
whitelist + immutable canonical (scored kopya/base_severity); Adım 4 aktivasyon
önkoşulu.

## Sonuç — round cap (5) doldu
Karar KULLANICIYA ait (Owner's Box, Rule 4). Traj-yakınsama net; Visionary önerisi:
9 düzeltme işlendi, plan inşaya hazır → USER OVERRIDE: SAME PAGE ile Adım 0'a geç.

## Round 6 — Codex NOT YET, 3 bulgu (2 FIX + 1 DEFER), işlendi
- Degraded fallback: degraded'da legacy baseline yeniden aç (asla kör kalma).
- event.Type whitelist gerçek tablo olarak yazıldı (score: file_open/ptrace/setid/
  kmod/memfd/bpf/setgid/mount/namespace/rawsock/unlink+Adım2; preserve: mass_delete/
  net_connect/dns_query/alert/process_exec/exit; defer: ağ-nesnesi yeniliği→B).
- Proof netleşti: legacy persistence bit-aynı; shadow store tek izinli yan etki.

## Round 7 (v4) — VERDICT: SAME PAGE
Codex 6 tur NOT YET sonrası v4 planını onayladı. Plan inşaya hazır.
Meeting kapandı; 7 turun tamamı SAME-PAGE-LOG.md + out-r*.txt kanıtında.

## Bağımsız denetim (Codex taze read-only, 2026-07-12) — planı YENİDEN SIRALADI
Meeting SAME PAGE (round 7) WHAT üzerinde anlaştı; bağımsız denetim ORDER'ı çürüttü:
- En büyük risk = sessiz eksik telemetri (health=healthy iken sensör kaybediyor olabilir).
- Sensörler entry-only (başarısız eylem başarılı gibi severity).
- Öneri: önce telemetri bütünlüğü + eylem başarısı KANITLA, sonra scoring.
- Degraded'da legacy baseline zayıf fallback (injection probe eşdeğeri değil) — dürüstçe
  "kapsam düştü" göster, "görünürlük korundu" deme.
Sonuç: PLAN.md yeniden sıralandı (Adım 0=telemetri, 1=başarı, 2=baseline emekli,
3=canlı doğrulama, 4=identity+scoring shadow→aktif, 5=yeni kapsam iteratif). KANBAN/
ROADMAP güncellendi + dürüst-durum sözlüğü eklendi.

---

# MEETING 2 — Adım 4: Kimlik + Novelty Scoring (PLAN-ADIM4.md) · 2026-07-14

## Round 1 (Codex, read-only) — VERDICT: NOT ALIGNED (20 bulgu: 5 BLOCKER, 11 MAJOR, 4 MINOR)

Bulgular (özet; tam metin /tmp koşum çıktısında, karar tablosu aşağıda):
1. BLOCKER "yalnız success öğrenir" uygulanamaz — mount/ns/rawsock/memfd/file_open/unlink entry-only, outcome yok
2. BLOCKER PID→fp cache PID-reuse/çift-ring altında yanlış kimlik — generation (tgid+starttime) şart
3. MAJOR fork-sonrası-exec'siz/zombie/kernel-thread yolları tasarımsız
4. MAJOR TOCTOU planda yazandan geniş — re-exec starttime'ı değiştirmez; mismatch metriği + aktivasyon şartı gerek
5. MAJOR fp üst planla uyumsuz (digest); ctime saniye çözünürlüğü yetersiz; mntns ayrı alan olmalı
6. BLOCKER durum makinesi çelişkili; fp-yaşı için fpMeta yok; normatif geçiş sırası yok
7. MAJOR approve API anahtarı (fp,class) ≠ store anahtarı (fp,class,qualifier); qualifier sözlüğü tanımsız
8. MAJOR N=1/24h ilk-gün-kompromizine dayanmaz; sticky sınıf-adı değil hesaplanan-sonuç bazlı olmalı; N=2 + generation + zaman-kovası
9. BLOCKER normatif base/floor/cap tablosu yok — "tam kombinasyon testi" tanımsız
10. MAJOR applyOutcome sırası/base_severity anlamı belirsiz; failed novelty ile yükselmemeli
11. BLOCKER bus tek pointer dağıtır — "bit-aynı" sözleşmesi yerinde-mutasyonla imkânsız; Sigma embra.* sızıntısı
12. MINOR correlate/respond severity OKUMUYOR (doğrulandı) ama Fields/Binary okuyor — iddia daraltılmalı
13. MAJOR self-suppression security-ring yoluna uygulanmıyor (mevcut bug) + cache yarışı
14. MAJOR internal/novelty PLAN.md'nin "rules" ifadesiyle çelişiyor; callback kontratı eksik
15. MAJOR "baseline store deseni" iddia edilen özelliklere sahip değil (version/.bak/corrupt yok)
16. MAJOR rock bölümlemesi bağımlılıkları ayırmıyor; Rock E rolling-health penceresine muhtaç
17-20. MINOR/MAJOR açık-soru önerileri (N=2, ctime_ns/statx, learning görünür, senkron lookup + arka plan flush, 5ms=SLO)

## Visionary kararları (rev.2'ye işlendi)
- 1,2,3,6,7,8,9,10,13,15,16,17,18,19,20: KABUL — plan revize edildi
  (Rock A0 outcome-önkoşulu; generation cache; fpMeta + normatif geçiş sırası;
  sticky=hesaplanan-sonuç-bazlı + N=2/kova; normatif tablo yazıldı; ortak
  pre-publish aşaması; sıkı store speci; rock'lar A0/A1/A2/B1/B2/C/D1/D2/E)
- 4: KABUL — fp_mismatch sayacı + shadow raporu + aktivasyon eşiği; kernel-tarafı
  inode yakalama Adım 5+/LSM'de, Rock E öncesi yeniden değerlendirilir
- 5: KABUL — ctime_ns (statx), binaryID/contextID ayrımı; digest PLAN.md'de
  "opsiyonel/Adım 5+" olarak güncellendi (üst plan düzeltildi, alt plan değil)
- 11: KISMEN — scored-copy çift akış REDDEDİLDİ (tek-event pipeline sadeliği;
  iki kaynaklı store/detect karmaşası). Yerine: tek akış + base_severity her
  zaman + severity-permütasyon regresyonu + taxonomy dışlaması. PLAN.md
  "bit-aynı" → "çıktı-eşdeğerliği" olarak güncellendi. Gerekçe loglandı.
- 12: KABUL — iddia "severity okumazlar" olarak daraltıldı, testle kilitlenir
- 14: KABUL — PLAN.md güncellendi (internal/novelty); kontrat Scorer interface
  + execmon-içi generation cache olarak netleştirildi

## Round 2 (Codex) — VERDICT: NOT ALIGNED
Round-1 durumları: 14 RESOLVED, 4 PARTIAL (4,8,9,19), 1 UNRESOLVED (17), 1 PARTIAL (#11 eki).
Yeni bulgular:
21. BLOCKER sticky↔score döngüsel bağımlılık → iki aşamalı kontrat gerek
22. MAJOR learning penceresi geçiş önceliğiyle etkisizleşiyor (N=2 pencere içinde normal/-1 verebilir)
23. BLOCKER Rock A0 mevcut pending/security_event ABI'siyle path bağlamını kaybeder (filename yok)
24. MAJOR A0 proof sınıf adıyla değil tracepoint manifestiyle tanımlanmalı (unlinkat/renameat2...)
25. MAJOR setgid tablo satırları mevcut kodla eşleşmiyor (reassert=low, other=info)
26. BLOCKER outcome-aware collector + outcome-körü correlate: başarısız AF_PACKET + unlink → sahte critical
27. BLOCKER "alarm üreten event öğrenilmez" pre-publish'te uygulanamaz → pending-candidate + gecikmeli commit + veto
28. MAJOR PLAN.md sticky'yi hâlâ sınıf-bazlı tarif ediyor
29. MAJOR path-string karşılaştırması TOCTOU doğrulaması için güvenilmez → dev/ino karşılaştır, unverifiable≠mismatch

## Visionary kararları (rev.3'e işlendi) — TÜMÜ KABUL
- 21: ClassifyBase→Lookup(sticky)→Apply üç adımlı kontrat
- 22: durum sırası değişti — T_learn kontrolü learned'dan ÖNCE (approved muaf)
- 23+24: Rock A0 kapsamı genişletildi — tracepoint manifesti + ABI (pending'e
  filename, sec-event'e path VEYA proc-ring'de exit-yayın; Integrator seçer)
- 25: setgid satırları koda birebir düzeltildi (to_root=high, reassert=low, other=info)
- 26: A0'a korelasyon success-gating eklendi + D1'e regresyon
- 27: pending-candidate + korelasyon-penceresi gecikmeli commit + generation-anahtarlı veto
- 28: PLAN.md sticky ifadesi sonuç-bazlı olarak düzeltildi
- 29: dev/ino karşılaştırma; unverifiable ayrı sayaç, string farkı kimlik bozmaz

## Round 3 (Codex) — VERDICT: NOT ALIGNED
Öncekiler: 21/22/24/25/26/28 RESOLVED; 4/8/23/27/29 PARTIAL→yeni bulgulara bağlandı; 17/19/#11-eki RESOLVED.
Yeni bulgular:
30. BLOCKER veto anahtarı mevcut alarmlardan üretilemez → CandidateKey event'te taşınır, correlator
    katkı-anahtarlarını saklar, alarm veto_keys taşır, teslim senkron publisher-wrapper (bus değil)
31. MAJOR A0'ın proc-ring alternatifi outcome/errno taşıyamıyor → pending+pathful sec-event NORMATİF, alternatif çıkarıldı
32. MAJOR dev/ino doğrulaması EMBRA ns'inde yanlış çözülür → /proc/<pid>/root/<path>; relative→unverifiable
33. MINOR learning maddesine "non-sticky içindir" netleştirmesi
34. MINOR veri modeline last_qualifying_bucket alanı
35. MINOR PLAN.md odak satırı internal/rules→internal/novelty+score düzeltildi
36. MINOR manifest "mevcut dönüşüm|yeni kapsam" etiketi; openat2 open_how decode testi

## Visionary kararları (rev.4) — TÜMÜ KABUL (30,31,32,33,34,35,36 plana işlendi)

## Round 4 (Codex) — VERDICT: SAME PAGE ✅
30-36 TÜMÜ RESOLVED. Veto/correlator yükü ve senkron wrapper uygulanabilir bulundu
(sıra: önce senkron Veto, sonra bus.Publish; novelty kilidi altında publisher çağrılmaz —
rock uygulama notu). İki uygulama detayı plana işlendi:
- candidate_key/veto_keys detect.Fields() dışlama listesine eklendi
- success-gating yalnız outcome-taşıyan event'lere (process_exec/net_connect elenmez)

MEETING 2 SONUÇ: 4 round, 36 bulgu (10 BLOCKER dahil) → tamamı çözüldü.
PLAN-ADIM4.md rev.4 uygulama sözleşmesidir. Rock sırası: A0→A1→A2→B1→B2→C→D1→D2 (E ayrı karar).
