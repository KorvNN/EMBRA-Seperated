// Package detect, EMBRA'nın Sigma tabanlı tespit motorudur.
//
// Motor yalnız Sigma parse eder; başka araçların kural DSL'lerine parser
// yazılmaz.
//
// Boru hattı:
//
//	event.Event ──► Fields() ──► map[string]string (Sigma taksonomisi)
//	                                     │
//	         Rule (Sigma YAML) ──► Engine.Eval ──► []Finding ──► alert event
//
// İki katman:
//   - Sigma değerlendirme (bu paket): tek-event kural eşleşmesi. Kapsanan
//     Sigma alt kümesi match.go başında belgelidir; tam spec gerekirse
//     sigma-go ile değiştirilebilir — arayüz (Rule/Engine) sabit kalır.
//   - Korelasyon (internal/correlate): zaman penceresi + süreç soyağacıyla
//     çok-adımlı desenler; Sigma tek-event modelinin ötesini kapsar.
//
// Field-mapping (taxonomy.go) asıl mühendislik yüküdür: bizim Event modelimizi
// Sigma'nın Sysmon-türevi alan adlarına (Image, CommandLine, TargetFilename...)
// eşler. Kural formatı hazır; onları bizim olaylarımıza bağlayan köprü budur.
package detect
