# PLAN — A: Ham-syscall baseline'ı alarm kaynağından emekli et

## Core Focus (tek cümle)
Dinamik baseline'ın "öğrenilmemiş ham syscall = alarm" davranışını timeline
alarm kaynağı olmaktan çıkarmak; öğrenilen profilleri veri olarak korumak; tehlikeli
"olağan akış dışı çağrı" tespitini zaten bunu bağlama duyarlı yapan sensör
katmanına (execmon güvenlik event'leri) bırakmak — Sigma, korelasyon, statik
profil, lolbin ve oto-tepkiye dokunmadan.

## Gerekçe (ölçülmüş)
- Çalışan örnek: 1116 alarmın 521'i baseline, hepsi medium, hepsi zararsız
  (Firefox iç süreçleri, plasmashell, pipewire, zsh, codex). Baseline'da tek TP yok.
- Tehlikeli çağrılar zaten sensör tarafından bağımsız ve bağlama duyarlı
  yakalanıyor: ptrace high/critical, modül/bpf/ham-soket high, setuid→root
  critical, yetki bırakma info, mount/ns medium/high (296 teknik-etiketli olay).
- Yani ham-syscall baseline, sensörün üstüne yalnız gürültü ekliyor; benzersiz
  tespit değeri yok. "Yeni syscall" düşük bilgili sinyal: read/write/mmap her
  yerde; 30 dk sonra donan profil her yeni kod yolunda "başlangıç anomalisi" basar.

## Kapsam DIŞI (bilinçli — ayrı işler)
- **C (ayrı tur):** Sensör severity'lerinin kendi FP'si (ör. ham soket, DNS
  resolver thread'lerinde bile sabit high). Bağlama duyarlı severity ayrı rock.
- **B (ayrı tur):** Ağ/dosya kimliği düzeyinde yenilik tespiti ("bu süreç ilk kez
  dış IP'ye bağlandı / ilk kez /etc'ye yazdı") — yeni yetenek.
- **A2 (takip):** Öğrenilen profili sensör/diğer event'lere "bu süreç için yeni"
  bağlamı olarak ilikleme (paketler-arası enrichment). Bu turda profil KORUNUR
  ama enrichment wiring'i yapılmaz.

## Rock 1 — Baseline sapma alarmını timeline'dan kaldır, öğrenmeyi koru
Tek dosya odağı: `internal/rules/engine.go` (+ `engine_test.go`).

1. `detectDeviationsLocked` artık **timeline alarmı ÜRETMEZ** (baseline sapması
   Evaluate'in yayınladığı alert listesine girmez). Firefox/zsh gibi süreçlerin
   ham syscall yeniliği hiç alarm olmaz.
2. **Öğrenme ve profiller korunur**: `updateBaseline` gözlem toplamaya, finalize
   etmeye, `candidateIsPoisoned` filtresine, disk kalıcılığına ve `/api/baseline`
   snapshot'ına aynen devam eder. Baseline paneli (profiller, onaylılar, öğrenme
   durumu) değişmez — yalnız alarm akışı kesilir.
3. **Diğer katmanlara dokunulmaz**: statik profil (`checkProfile`), lolbin
   (`checkLolbins`), Sigma (`internal/detect`), korelasyon (`internal/correlate`),
   execmon güvenlik event'leri ve oto-tepki (`internal/respond`, correlation +
   mass_delete tetikleyicisi) davranışsal olarak aynı kalır.
4. `min_deviation_syscalls` / `ignore_processes` gibi baseline-sapma
   ayarları artık alarm üretmediğinden işlevsizleşir; konfig şeması geriye uyumlu
   bırakılır (kaldırma ayrı temizlik), yalnız sapma-alarmı yolu susar.

## Done looks like
- Zararsız baseline sapması timeline'a HİÇ alarm basmaz (panelde 521→0 baseline).
- `/api/baseline` hâlâ öğrenilen profilleri, onaylıları ve öğrenme durumunu döner.
- Statik profil ve lolbin alarmları eskisi gibi üretilir ve severity'leri değişmez.
- Sigma, korelasyon, sensör event'leri ve oto-tepki davranışı ölçülebilir biçimde
  değişmez.

## Proof
```
go test ./internal/rules/... -v
go test ./... && go vet ./...
```
Testler (`engine_test.go`) kanıtlamalı:
1. **no-baseline-alarm**: finalize edilmiş baseline + zararsız yeni syscall →
   Evaluate baseline kaynaklı alarm yayınlamaz (publish sayısı 0).
2. **profiller-korunur**: aynı senaryoda `BaselineSnapshot` öğrenilen profili ve
   onaylıları hâlâ döndürür; öğrenme durumu bozulmaz.
3. **statik-korunur**: yasaklı syscall yapan süreç hâlâ `checkProfile` alarmı
   üretir (severity değişmez); lolbin kombinasyonu hâlâ alarm üretir.
4. **respond-etkilenmez**: baseline yolunun susması oto-tepki trigger'ını
   etkilemez (respond yalnız correlation + mass_delete dinler — regresyon).
```
