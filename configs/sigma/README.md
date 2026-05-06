# Sigma kuralları

EMBRA tespit motoru (`internal/detect`) **yalnız Sigma** parse eder
(ROADMAP İlke 2). Bu dizine düşen `*.yml` / `*.yaml` Sigma kuralları açılışta
`detect.LoadDir` ile yüklenir.

## Kural kaynağı
- **SigmaHQ Linux ruleset** → `linux/` + `linux-threat-hunting/` altında
  gömülü (2026-07-08 snapshot'ı): `process_creation` + `network_connection` +
  `file_event` kategorilerinden, motorun desteklediği alan/modifier kümesine
  uyan **133 kural** (`ParentImage`/`ParentCommandLine` eşlemesi execmon'un
  `/proc/<ppid>/exe` okumasıyla desteklenir). Elenen 6: `DestinationHostname`
  (ters DNS yok), `Initiated`, `LogonId` alanları. `auditd`/`builtin`
  dizinleri alınmadı (o log kaynakları bizde yok) — SigmaHQ'daki Linux
  içeriğinin geri kalanı budur; ekosistem Windows'a göre küçüktür (~214 kural).
  Lisans: DRL 1.1 (`LICENSE-SigmaHQ`) — dosyalar olduğu gibi kopyalanır,
  attribution (author/id) korunur. Faz 5 content updater ile sürümlenecek.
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
düz değerlerde `*`/`?` joker'leri (`\*` kaçışı literal), `null` (alan-yok)
semantiği, `and/or/not/(...)` ve `N of them` / `N of sel_*` nicelik
belirteçleri. **Bilinmeyen modifier taşıyan kural yüklenmez** (sessiz yanlış
sonuç yerine ret; dosya atlanır, kalanlar çalışır). Tam spec
(base64/cidr/lt/gt, aggregation) gerekirse motor sigma-go ile değiştirilir;
`Rule`/`Engine` arayüzü sabit kalır.
