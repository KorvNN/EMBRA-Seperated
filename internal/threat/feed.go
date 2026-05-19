// internal/threat/feed.go
//
// Threat-intel feed güncelleyicisi. "Tek binary" ilkesine uygun: harici
// cron/script yok — binary'nin içindeki bir goroutine açılışta ve düzenli
// aralıklarla feed'leri indirir, DB'ye kaynak bazlı işler ve diske cache'ler.
// Restart'ta önce cache yüklenir (offline başlar), arkada tazesi gelir.
//
// Varsayılan feed'ler (abuse.ch, JSON, ücretsiz):
//   - ThreatFox ip:port export'u — son 30 günün botnet C2 IOC'leri (~binlerce)
//   - Feodo Tracker ipblocklist — aktif botnet C2'leri (küçük ama süzülmüş)
//
// Lookup'lar tamamen lokaldir — VirusTotal gibi sorgu API'lerinin aksine
// hiçbir bağlantı hedefi dış servise gönderilmez. abuse.ch indirmeler için
// Auth-Key istemeye başlarsa: EMBRA_ABUSECH_KEY (ücretsiz kayıt).
package threat

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	neturl "net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// Varsayılanlar. URL ve aralık rules.yaml'dan değiştirilebilir.
var DefaultFeedURLs = []string{
	"https://threatfox.abuse.ch/export/json/ip-port/recent/",
	"https://feodotracker.abuse.ch/downloads/ipblocklist.json",
	"https://siberguvenlik.gov.tr/api/address/index?type=ip&per-page=1000",
	"https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
	"https://cinsscore.com/list/ci-badguys.txt",
	"https://lists.blocklist.de/lists/all.txt",
}

// txtFeedMeta, düz metin feed'lerin (satır başına bir IP; metin meta veri
// taşımaz) host'a göre etiketi ve tehdit durumudur. C2/ele geçirilmiş sunucu
// listeleri malicious; saldırgan/tarayıcı listeleri suspicious'tur (dışa
// giden bir bağlantının hedefi olmaları C2 kadar kesin bir gösterge değildir).
var txtFeedMeta = map[string]struct {
	note   string
	status string
}{
	"rules.emergingthreats.net": {"Emerging Threats: ele geçirilmiş sunucu", StatusMalicious},
	"cinsscore.com":             {"CINS Army: aktif saldırgan IP", StatusSuspicious},
	"lists.blocklist.de":        {"blocklist.de: saldırgan IP", StatusSuspicious},
}

const (
	defaultInterval = 6 * time.Hour
	fetchTimeout    = 30 * time.Second
	maxFeedBytes    = 32 << 20 // 32 MB üst sınır (bozuk/şişkin yanıt koruması)

	// EnvAuthKey, abuse.ch Auth-Key'i (ücretsiz kayıtla alınır) taşır.
	EnvAuthKey = "EMBRA_ABUSECH_KEY"
)

// feodoEntry, Feodo Tracker ipblocklist.json'ının tek kaydıdır.
type feodoEntry struct {
	IPAddress string `json:"ip_address"`
	Status    string `json:"status"` // "online" / "offline"
	Malware   string `json:"malware"`
}

// tfEntry, ThreatFox export'unun tek IOC kaydıdır.
type tfEntry struct {
	IOCValue        string `json:"ioc_value"` // "1.2.3.4:443"
	IOCType         string `json:"ioc_type"`  // "ip:port"
	ThreatType      string `json:"threat_type"`
	MalwarePrint    string `json:"malware_printable"`
	ConfidenceLevel int    `json:"confidence_level"`
}

// usomPage, USOM (siberguvenlik.gov.tr) address API'sinin tek sayfasıdır.
// API sayfalıdır: totalCount doluncaya dek ?page=N ile devam edilir.
type usomPage struct {
	TotalCount int `json:"totalCount"`
	Count      int `json:"count"`
	Models     []struct {
		URL         string `json:"url"` // type=ip için düz IP
		Type        string `json:"type"`
		Criticality int    `json:"criticality_level"` // 1 en yüksek — 10 en düşük
	} `json:"models"`
}

// cacheFile, diskteki feed kopyasının biçimidir (threatfeed.json).
type cacheFile struct {
	FetchedAt time.Time        `json:"fetched_at"`
	URLs      []string         `json:"urls"`
	Entries   map[string]Entry `json:"entries"`
}

// FeedStatus, /api ve loglar için anlık feed durumudur.
type FeedStatus struct {
	Enabled   bool      `json:"enabled"`
	URLs      []string  `json:"urls"`
	Count     int       `json:"count"` // feed kaynaklı IP sayısı
	FetchedAt time.Time `json:"fetched_at,omitempty"`
	LastError string    `json:"last_error,omitempty"`
}

// Updater, feed'leri indirip DB'ye ve disk cache'ine işler.
type Updater struct {
	db        *DB
	urls      []string
	interval  time.Duration
	cachePath string
	authKey   string
	logf      func(format string, args ...any) // nil olabilir

	mu     sync.Mutex
	status FeedStatus
}

// NewUpdater bir feed güncelleyicisi kurar. url boşsa varsayılan feed'ler,
// doluysa yalnız o URL kullanılır. interval <= 0 ise varsayılan aralık.
// cachePath boşsa disk cache'i devre dışıdır. logf nil olabilir.
func NewUpdater(db *DB, url string, interval time.Duration, cachePath string, logf func(string, ...any)) *Updater {
	urls := DefaultFeedURLs
	if url != "" {
		urls = []string{url}
	}
	if interval <= 0 {
		interval = defaultInterval
	}
	return &Updater{
		db:        db,
		urls:      urls,
		interval:  interval,
		cachePath: cachePath,
		authKey:   os.Getenv(EnvAuthKey),
		logf:      logf,
		status:    FeedStatus{Enabled: true, URLs: urls},
	}
}

// Start, önce disk cache'ini yükler (varsa — offline başlangıç), sonra
// arka planda ilk indirmeyi ve periyodik yenilemeyi başlatır.
func (u *Updater) Start() {
	if n, at, err := u.loadCache(); err == nil && n > 0 {
		u.setStatus(n, at, "")
		u.log("disk cache'inden %d zararlı IP yüklendi (indirme: %s)", n, at.Format("2006-01-02 15:04"))
	}
	go func() {
		u.refresh()
		t := time.NewTicker(u.interval)
		defer t.Stop()
		for range t.C {
			u.refresh()
		}
	}()
}

// Status, anlık feed durumunun kopyasını döndürür.
func (u *Updater) Status() FeedStatus {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.status
}

// refresh, tüm feed'leri indirip birleştirir; en az biri başarılıysa DB +
// cache güncellenir, hepsi başarısızsa mevcut veri (cache/gömülü) kalır.
func (u *Updater) refresh() {
	merged := map[string]Entry{}
	var errs []string
	for _, url := range u.urls {
		entries, err := u.fetch(url)
		if err != nil {
			errs = append(errs, fmt.Sprintf("%s: %v", url, err))
			continue
		}
		for ip, e := range entries {
			// Önce gelen feed öncelikli (ThreatFox notu daha zengin).
			if _, ok := merged[ip]; !ok {
				merged[ip] = e
			}
		}
	}
	errText := strings.Join(errs, " · ")
	if len(merged) == 0 {
		u.mu.Lock()
		u.status.LastError = errText
		u.mu.Unlock()
		u.log("hiçbir feed indirilemedi (mevcut liste korunur): %s", errText)
		return
	}
	n := u.db.ReplaceSource(SourceFeed, merged)
	now := time.Now()
	u.setStatus(n, now, errText)
	u.saveCache(merged, now)
	if errText != "" {
		u.log("feed kısmen güncellendi: %d C2 IP'si (hatalı kaynak: %s)", n, errText)
	} else {
		u.log("feed güncellendi: %d C2 IP'si (%d kaynak)", n, len(u.urls))
	}
}

// fetch, tek bir feed'i indirir ve biçimini otomatik algılayarak çözer:
// JSON dizisi → Feodo; JSON nesnesi → USOM (sayfalı, "models" alanı) ya da
// ThreatFox export'u.
func (u *Updater) fetch(url string) (map[string]Entry, error) {
	data, err := u.fetchBody(url)
	if err != nil {
		return nil, err
	}

	var entries map[string]Entry
	switch firstByte(data) {
	case '[':
		entries, err = parseFeodo(data)
	case '{':
		var up usomPage
		if json.Unmarshal(data, &up) == nil && len(up.Models) > 0 {
			entries, err = u.fetchUSOMPages(url, up)
		} else {
			entries, err = parseThreatFox(data)
		}
	default:
		entries, err = parsePlainText(data, url)
	}
	if err != nil {
		return nil, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("feed boş döndü — biçim değişmiş olabilir")
	}
	return entries, nil
}

// fetchBody, tek bir HTTP GET yapıp gövdeyi sınırlı okur.
func (u *Updater) fetchBody(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "EMBRA threat-feed")
	if u.authKey != "" {
		req.Header.Set("Auth-Key", u.authKey)
	}
	client := &http.Client{Timeout: fetchTimeout}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return nil, fmt.Errorf("feed kimlik doğrulama istedi (HTTP %d) — ücretsiz Auth-Key alıp %s ortam değişkenine koy: https://auth.abuse.ch/", resp.StatusCode, EnvAuthKey)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("feed HTTP %d döndü", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxFeedBytes))
}

// fetchUSOMPages, ilk sayfası çözülmüş USOM feed'inin kalan sayfalarını
// indirir. Sayfa hatasında o ana kadarki kısmi sonuç kullanılır.
func (u *Updater) fetchUSOMPages(url string, first usomPage) (map[string]Entry, error) {
	const maxPages = 50 // güvenlik üst sınırı (per-page=1000 → 50K IP)
	entries := map[string]Entry{}
	addUSOM(entries, first)
	for page := 2; page <= maxPages && len(entries) < first.TotalCount; page++ {
		data, err := u.fetchBody(fmt.Sprintf("%s&page=%d", url, page))
		if err != nil {
			break
		}
		var p usomPage
		if json.Unmarshal(data, &p) != nil || len(p.Models) == 0 {
			break
		}
		addUSOM(entries, p)
	}
	return entries, nil
}

// addUSOM, bir USOM sayfasının IP kayıtlarını Entry haritasına işler.
// Kritiklik 1 (en yüksek) — 10 (en düşük): 8 ve üstü önem malicious,
// gerisi suspicious olarak eşlenir.
func addUSOM(entries map[string]Entry, p usomPage) {
	for _, m := range p.Models {
		if m.Type != "ip" || m.URL == "" {
			continue
		}
		status := StatusMalicious
		if m.Criticality > 8 {
			status = StatusSuspicious
		}
		entries[m.URL] = Entry{
			Status: status,
			Note:   fmt.Sprintf("USOM zararlı adres (kritiklik %d)", m.Criticality),
		}
	}
}

// parseFeodo, Feodo Tracker ipblocklist.json dizisini çözer.
func parseFeodo(data []byte) (map[string]Entry, error) {
	var raw []feodoEntry
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("Feodo JSON çözülemedi: %w", err)
	}
	entries := make(map[string]Entry, len(raw))
	for _, e := range raw {
		if e.IPAddress == "" {
			continue
		}
		note := "Feodo C2"
		if e.Malware != "" {
			note += ": " + e.Malware
		}
		// "offline" işaretli C2'ler düşürülmez ama şüpheliye iner:
		// sunucu kapansa da o IP'ye giden süreç incelemeye değer.
		status := StatusMalicious
		if e.Status == "offline" {
			status = StatusSuspicious
			note += " (offline)"
		}
		entries[e.IPAddress] = Entry{Status: status, Note: note}
	}
	return entries, nil
}

// parseThreatFox, ThreatFox export nesnesini ({"id":[kayıt], ...}) çözer.
func parseThreatFox(data []byte) (map[string]Entry, error) {
	var raw map[string][]tfEntry
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("ThreatFox JSON çözülemedi: %w", err)
	}
	entries := make(map[string]Entry, len(raw))
	for _, list := range raw {
		for _, e := range list {
			if e.IOCType != "ip:port" {
				continue
			}
			ip, _, err := net.SplitHostPort(e.IOCValue)
			if err != nil {
				continue
			}
			note := "ThreatFox"
			if e.MalwarePrint != "" {
				note += ": " + e.MalwarePrint
			}
			if e.ThreatType != "" {
				note += " (" + e.ThreatType + ")"
			}
			// Düşük güvenilirlikli IOC'ler şüpheli olarak işaretlenir.
			status := StatusMalicious
			if e.ConfidenceLevel < 50 {
				status = StatusSuspicious
			}
			entries[ip] = Entry{Status: status, Note: note}
		}
	}
	return entries, nil
}

// parsePlainText, satır başına bir IP taşıyan düz metin feed'i çözer
// ('#' yorum satırları atlanır). Etiket/durum txtFeedMeta'dan gelir;
// bilinmeyen host için suspicious + host adı kullanılır.
func parsePlainText(data []byte, feedURL string) (map[string]Entry, error) {
	meta := struct {
		note   string
		status string
	}{"", StatusSuspicious}
	if parsed, err := neturl.Parse(feedURL); err == nil {
		if m, ok := txtFeedMeta[parsed.Hostname()]; ok {
			meta = m
		} else {
			meta.note = parsed.Hostname()
		}
	}
	entries := map[string]Entry{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if net.ParseIP(line) == nil {
			continue
		}
		entries[line] = Entry{Status: meta.status, Note: meta.note}
	}
	return entries, nil
}

// firstByte, boşlukları atlayıp ilk anlamlı baytı döndürür.
func firstByte(data []byte) byte {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	if len(trimmed) == 0 {
		return 0
	}
	return trimmed[0]
}

// saveCache, feed'i atomik olarak diske yazar (tmp + rename).
func (u *Updater) saveCache(entries map[string]Entry, at time.Time) {
	if u.cachePath == "" {
		return
	}
	data, err := json.MarshalIndent(cacheFile{FetchedAt: at, URLs: u.urls, Entries: entries}, "", "  ")
	if err != nil {
		return
	}
	tmp := u.cachePath + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		u.log("feed cache yazılamadı: %v", err)
		return
	}
	if err := os.Rename(tmp, u.cachePath); err != nil {
		u.log("feed cache taşınamadı: %v", err)
	}
}

// loadCache, diskteki son feed kopyasını DB'ye işler.
func (u *Updater) loadCache() (int, time.Time, error) {
	if u.cachePath == "" {
		return 0, time.Time{}, os.ErrNotExist
	}
	data, err := os.ReadFile(u.cachePath)
	if err != nil {
		return 0, time.Time{}, err
	}
	var c cacheFile
	if err := json.Unmarshal(data, &c); err != nil {
		return 0, time.Time{}, err
	}
	return u.db.ReplaceSource(SourceFeed, c.Entries), c.FetchedAt, nil
}

func (u *Updater) setStatus(n int, at time.Time, errText string) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.status.Count = n
	u.status.FetchedAt = at
	u.status.LastError = errText
}

func (u *Updater) log(format string, args ...any) {
	if u.logf != nil {
		u.logf(format, args...)
	}
}
