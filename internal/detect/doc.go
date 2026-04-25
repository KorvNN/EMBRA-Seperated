// Package detect, EMBRA'nın Sigma tabanlı tespit motorudur (Faz 3 iskeleti).
//
// Tasarım kararı (ROADMAP İlke 2): motor YALNIZ Sigma parse eder — nötr,
// satıcı-bağımsız açık standart. Başka bir aracın kural DSL'ine (ör. Falco
// koşul dili) parser yazılmaz; bu, satıcı bağımlılığını parse-time'a taşır
// ve motoru o projeye kilitlerdi. Falco/Tracee/Kunai yalnız FİKİR kaynağıdır.
//
// Boru hattı:
//
//	event.Event ──► Fields() ──► map[string]string (Sigma taksonomisi)
//	                                     │
//	         Rule (Sigma YAML) ──► Engine.Eval ──► []Finding ──► alert event
//
// İki katman:
//   - Sigma değerlendirme (bu paket): tek-event kural eşleşmesi. Kapsanan
//     Sigma alt kümesi match.go başında belgelidir; tam spec gerekирse
//     sigma-go ile değiştirilebilir — arayüz (Rule/Engine) sabit kalır.
//   - Korelasyon (ileride): exec soyağacı + zaman penceresi + memfd→exec
//     fileless zinciri. Sigma tek-event modelinin ötesi; ayrı dosyada gelecek.
//
// Field-mapping (taxonomy.go) asıl mühendislik yüküdür: bizim Event modelimizi
// Sigma'nın Sysmon-türevi alan adlarına (Image, CommandLine, TargetFilename...)
// eşler. Kural formatı hazır; onları bizim olaylarımıza bağlayan köprü budur.
package detect
