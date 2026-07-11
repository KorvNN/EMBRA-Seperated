# PLAN — Baseline'ı destekleyici sinyale indir (S2)

## Core Focus (tek cümle)
EMBRA'nın dinamik baseline katmanını birincil alarm kaynağından çıkarıp, yalnız
başka güçlü bir sinyalle korele olduğunda öne çıkan **düşük-gürültülü
destekleyici** bir sinyale indirmek — Sigma, korelasyon, statik profil, hassas
eBPF event'leri ve oto-tepki davranışına **dokunmadan** ve **yeni config
parametresi eklemeden**.

## Gerekçe (ölçülmüş)
Çalışan örnekte 1116 alarmın 521'i baseline; hepsi **medium** ve hepsi zararsız
(Firefox iç süreçleri "Web Content"/"Isolated Web Co"/"RDD Process"/forkserver,
plasmashell, pipewire/wireplumber, zsh, codex). Baseline'da **tek bir true
positive yok**. Panel varsayılan eşiği "orta+" olduğundan bu gürültü tam görünür
eşikte patlıyor. Ayrılacak sinyal olmadığı için parametre ayarı değil, yapısal
geri-çekme doğru hamle.

## Kapsam DIŞI (bilinçli)
- Sigma/korelasyon sonuçlarını engine'e geri besleyip çapraz-korelasyonla
  yükseltme: bu paketler-arası mimari değişiklik; ayrı rock. Bu rock'ta
  korelasyon **engine-içi** sinyallerle (statik profil/lolbin + riskli syscall
  seti) yapılır.
- Yeni "anomaly" severity katmanı / taksonomi genişletmesi. Mevcut `low`
  kullanılır (panel eşiği zaten medium+, `low` default görünümden düşer).
- Yeni `configs/rules.yaml` knob'u. Riskli syscall seti ve coalescing penceresi
  kod sabiti.

## Rock 1 — Baseline severity demotion + engine-içi korelasyon + PID-bağımsız coalescing

Tek dosya odağı: `internal/rules/engine.go` (+ `engine_test.go`). Üç parça:

### A. Severity demotion
`detectDeviationsLocked` (engine.go ~328) baseline sapma alarmının sabit
`Severity: "medium"` değeri **`"low"`** olur. Böylece korele olmayan ham syscall
yeniliği panelin varsayılan medium+ eşiğinin altına iner.

### B. Engine-içi korelasyonla yükseltme
Bir baseline sapması, YALNIZ aşağıdakilerden biri varsa `medium`'a yükselir
(aksi halde `low` kalır):
- Sapma kümesi kod-sabiti **riskli syscall seti**nden en az birini içeriyorsa
  (ptrace, memfd_create, init_module, finit_module, delete_module, bpf, mount,
  setns, unshare, socket, connect). Bu set execmon'ın hassas-event mantığıyla
  aynı TTP ailesinden türetilir.
- VEYA aynı süreç (aynı PID) o turda statik profil / lolbin alarmı da üretmişse
  (Evaluate zaten iki katmanı da aynı turda görür; PID ile eşleştir).

Yükseltme mantığı Evaluate içinde, iki katman da üretildikten sonra çalışır;
paket-dışı bağımlılık yok.

### C. PID-bağımsız coalescing + cooldown (yalnız baseline)
- Dedup anahtarı baseline alarmları için `Source|PID|Reason`'dan
  **`Source|Process|Reason`**'a iner (PID düşer): aynı süreç+sapma yeni PID'de
  timeline'ı tekrar doldurmaz.
- `prevKeys` yalnız ardışık turu bastırıyor; baseline için gerçek zaman
  penceresi eklenir: `lastBaselinePublished map[string]time.Time` + kod-sabiti
  cooldown (5 dk). Aynı baseline anahtarı pencere dolmadan tekrar publish
  edilmez. `latest` (panel snapshot'ı) etkilenmez — yalnız timeline'a publish
  akışı seyrelir.
- Statik/lolbin alarmların dedup davranışı **değişmez** (PID + reason korunur);
  birincil tespitin sadakati bozulmaz.

## Done looks like
- Zararsız baseline sapması `low` severity üretir, panel default (medium+)
  görünümünde çıkmaz.
- Riskli-syscall içeren VEYA aynı PID'de statik/lolbin alarmı olan baseline
  sapması `medium` üretir.
- Aynı süreç+sapma yeni PID'de veya sonraki turlarda 5 dk içinde timeline'a
  tekrar basılmaz.
- Statik profil, lolbin, Sigma, korelasyon, eBPF event'leri ve oto-tepki
  (correlation + mass_delete tetikleyicisi) **davranışsal olarak değişmez**.

## Proof
```
go test ./internal/rules/... -v
go test ./... && go vet ./...
```
Yeni/güncellenmiş testler (`engine_test.go`) kanıtlamalı:
1. **demotion**: öğrenilmiş profil + zararsız yeni syscall → alarm `low`.
2. **escalate-risky**: sapma kümesi riskli syscall içerir → `medium`.
3. **escalate-corroborated**: aynı PID statik/lolbin alarmı da üretmiş → `medium`.
4. **coalesce-pid**: aynı süreç+sapma iki farklı PID → timeline'a bir kez publish.
5. **coalesce-cooldown**: aynı anahtar pencere içinde tekrar → publish yok;
   pencere sonrası → tekrar publish.
6. **no-impact**: statik profil alarmı hâlâ kendi severity'sinde; lolbin
   severity'si değişmez; baseline demotion oto-tepki trigger'ını etkilemez
   (respond yalnız correlation + mass_delete dinler — regresyonla doğrula).
```
