// internal/clog/clog.go
//
// Renkli, hizalı terminal çıktısı için küçük yardımcılar. Çıktı bir
// TTY değilse (pipe/journald) ya da NO_COLOR ayarlıysa renkler otomatik
// kapanır; içerik aynı kalır, yalnız ANSI kodları düşer.
package clog

import (
	"fmt"
	"os"
	"strings"
	"time"
)

var colors = detectColor()

func detectColor() bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	fi, err := os.Stderr.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func paint(code, s string) string {
	if !colors {
		return s
	}
	return "\x1b[" + code + "m" + s + "\x1b[0m"
}

func green(s string) string  { return paint("32", s) }
func yellow(s string) string { return paint("33", s) }
func red(s string) string    { return paint("31", s) }
func cyan(s string) string   { return paint("36", s) }
func dim(s string) string    { return paint("2", s) }
func bold(s string) string   { return paint("1", s) }

func stamp() string { return dim(time.Now().Format("15:04:05")) }

// line, "SAAT  işaret ETIKET  mesaj" düzeninde tek satır basar.
// Etiket 10 karaktere hizalanır ki açılış satırları alt alta otursun.
func line(mark, label, format string, args ...any) {
	fmt.Fprintf(os.Stderr, "%s  %s %s  %s\n",
		stamp(), mark, bold(fmt.Sprintf("%-10s", label)), fmt.Sprintf(format, args...))
}

// Banner, açılışta ürün başlığını basar.
func Banner(subtitle string) {
	fmt.Fprintf(os.Stderr, "\n  %s  %s\n  %s\n\n",
		bold(cyan("EMBRA")), dim(subtitle), dim(strings.Repeat("─", 56)))
}

// OK, başarıyla tamamlanan bir açılış adımını basar (yeşil ✓).
func OK(label, format string, args ...any) { line(green("✓"), label, format, args...) }

// Warn, dikkat gerektiren bir durumu basar (sarı ⚠).
func Warn(label, format string, args ...any) { line(yellow("⚠"), label, format, args...) }

// Info, nötr bir bilgi satırı basar (mavi ●).
func Info(label, format string, args ...any) { line(cyan("●"), label, format, args...) }

// Errorf, kalıcı olmayan bir hatayı basar (kırmızı ✗).
func Errorf(label, format string, args ...any) { line(red("✗"), label, format, args...) }

// Fatal, hatayı basıp süreci sonlandırır.
func Fatal(label string, err error) {
	line(red("✗"), label, "%v", err)
	os.Exit(1)
}

// TokenBox, oturumluk token'ı kopyalaması kolay bir kutu içinde gösterir.
func TokenBox(token string) {
	inner := len(token) + 2
	top := "┌" + strings.Repeat("─", inner) + "┐"
	mid := "│ " + bold(cyan(token)) + " │"
	bot := "└" + strings.Repeat("─", inner) + "┘"
	fmt.Fprintf(os.Stderr, "\n      %s\n      %s\n      %s\n\n", dim(top), mid, dim(bot))
}

// Event, canlı event akışında tek satır basar (EMBRA_EVENT_LOG=1).
// İşaret severity'ye göre renklenir; etiket event tipini taşır.
func Event(kind, severity, format string, args ...any) {
	var mark string
	switch severity {
	case "critical", "high":
		mark = red("▲")
	case "medium":
		mark = yellow("▲")
	default:
		mark = dim("·")
	}
	line(mark, kind, format, args...)
}

// Ready, sunucunun dinlemeye başladığını vurgulu basar.
func Ready(url string) {
	fmt.Fprintf(os.Stderr, "\n%s  %s %s  %s\n\n",
		stamp(), green("●"), bold("HAZIR     "), bold(green(url)))
}
