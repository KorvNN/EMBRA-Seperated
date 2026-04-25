# Sigma kuralları

EMBRA tespit motoru (`internal/detect`) **yalnız Sigma** parse eder
(ROADMAP İlke 2). Bu dizine düşen `*.yml` / `*.yaml` Sigma kuralları açılışta
`detect.LoadDir` ile yüklenir.

## Kural kaynağı
- **SigmaHQ Linux ruleset** (`rules/linux/` — `process_creation`,
  `network_connection`, `file_event`, `auditd`) birincil içerik. Faz 5 content
  updater ile sürümlenip buraya akacak; attribution korunur (DRL — yazar alanı).
- Falco/Tracee/Kunai bir aracın kural DSL'i değil; kodladıkları TTP'nin
  Sigma-native karşılığını buraya yazarız (format değil, fikir devralınır).

## Alan eşlemesi
Kurallar Sigma'nın Sysmon-türevi alan adlarını kullanır (`Image`,
`CommandLine`, `ParentImage`, `TargetFilename`, `DestinationIp`...). Bunların
bizim `event.Event` modeline eşlenişi `internal/detect/taxonomy.go`
içindedir. Kendi kurallarımız yerel alanlara `embra.` ön ekiyle erişebilir
(ör. `embra.type: ptrace`, `embra.request: POKEDATA`).

## Kapsanan Sigma alt kümesi
Şu an gömülü değerlendirici bir alt küme destekler (bkz. `match.go` başı):
selection map/list, `contains|startswith|endswith|re|all` modifier'ları,
`and/or/not/(...)` ve `N of them` / `N of sel_*` nicelik belirteçleri. Tam
spec (base64/cidr/lt/gt, aggregation) gerekirse motor sigma-go ile
değiştirilir; `Rule`/`Engine` arayüzü sabit kalır.
