// internal/threat/feed.go
//
// Threat-intel feed güncelleyicisi. "Tek binary" ilkesine uygun: harici
// cron/script yok — binary'nin içindeki bir goroutine açılışta ve düzenli
// aralıklarla feed'leri indirir, DB'ye kaynak bazlı işler ve diske cache'ler.
// Restart'ta önce cache yüklenir (offline başlar), arkada tazesi gelir.
//
// Varsayılan feed'ler (hepsi ücretsiz): abuse.ch ThreatFox + Feodo Tracker +
// URLhaus, USOM ulusal listesi (IP + ~460K zararlı domain), Emerging Threats /
// CINS Army / blocklist.de (düz metin IP listeleri) ve FireHOL Level 1 (CIDR
// blokları — yüz milyonlarca zararlı IP'yi kapsar). Domain kayıtları dnsmon'un
// DNS sorgu eşleştirmesinde kullanılır; CIDR blokları IP aralığı eşleştirmesinde.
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
// USOM sayfalıdır (per-page sayfa boyutudur, üst sınır değil) — totalCount
// doluncaya dek tüm sayfalar indirilir. Kaynaklar IP + domain karışıktır;
// düz metin listeler IP, domain ve hosts-file ("0.0.0.0 domain") biçimini
// kabul eder (parsePlainText).
var DefaultFeedURLs = []string{
	"https://threatfox.abuse.ch/export/json/ip-port/recent/",
	"https://feodotracker.abuse.ch/downloads/ipblocklist.json",
	"https://siberguvenlik.gov.tr/api/address/index?type=ip&per-page=5000",
	"https://siberguvenlik.gov.tr/api/address/index?type=domain&per-page=5000",
	"https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
	"https://cinsscore.com/list/ci-badguys.txt",
	"https://lists.blocklist.de/lists/all.txt",
	// abuse.ch URLhaus: aktif zararlı dağıtım domain'leri (hosts biçimi).
	"https://urlhaus.abuse.ch/downloads/hostfile/",
	// FireHOL Level 1: Spamhaus DROP + DShield + Feodo + bogon agregatı,
	// CIDR blokları — birkaç bin blok, ~yüz milyonlarca zararlı IP'yi kapsar.
	"https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset",
}

// SourceName, bir feed URL'sini insan-okur kaynak adına çevirir; UI ve
// loglar ham URL yerine bunu gösterir.
func SourceName(url string) string {
	parsed, err := neturl.Parse(url)
	if err != nil {
		return url
	}
	host := parsed.Hostname()
	switch host {
	case "threatfox.abuse.ch":
		return "abuse.ch ThreatFox"
	case "feodotracker.abuse.ch":
		return "abuse.ch Feodo Tracker"
	case "siberguvenlik.gov.tr":
		if parsed.Query().Get("type") == "domain" {
			return "USOM (domain)"
		}
		return "USOM (IP)"
	case "rules.emergingthreats.net":
		return "Emerging Threats"
	case "cinsscore.com":
		return "CINS Army"
	case "lists.blocklist.de":
		return "blocklist.de"
	case "urlhaus.abuse.ch":
		return "abuse.ch URLhaus"
	case "raw.githubusercontent.com":
		if strings.Contains(parsed.Path, "firehol") {
			return "FireHOL Level 1"
		}
	}
	return host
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
	"urlhaus.abuse.ch":          {"URLhaus: zararlı dağıtım", StatusMalicious},
	"raw.githubusercontent.com": {"FireHOL Level1: zararlı ağ bloğu", StatusMalicious},
}

const (
	defaultInterval = 6 * time.Hour
	fetchTimeout    = 30 * time.Second
	maxFeedBytes    = 32 << 20                // 32 MB üst sınır (bozuk/şişkin yanıt koruması)
	usomPageDelay   = 1500 * time.Millisecond // USOM sayfaları arası pacing (rate-limit'e girmemek için)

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
// Sources saklanır ki restart sonrası (taze indirme bitmeden) panel
// kaynak sayaçlarını gösterebilsin.
type cacheFile struct {
	FetchedAt time.Time        `json:"fetched_at"`
	URLs      []string         `json:"urls"`
	Sources   []FeedSource     `json:"sources,omitempty"`
	Entries   map[string]Entry `json:"entries"`
}

// FeedSource, tek bir kaynağın son indirme sonucudur.
type FeedSource struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Error string `json:"error,omitempty"`
}

// FeedStatus, /api ve loglar için anlık feed durumudur.
type FeedStatus struct {
	Enabled   bool         `json:"enabled"`
	URLs      []string     `json:"urls"`
	Sources   []FeedSource `json:"sources,omitempty"`
	Count     int          `json:"count"`             // feed kaynaklı toplam kayıt
	Domains   int          `json:"domains,omitempty"` // bunların kaçı domain
	FetchedAt time.Time    `json:"fetched_at,omitempty"`
	LastError string       `json:"last_error,omitempty"`
}

// Updater, feed'leri indirip DB'ye ve disk cache'ine işler.
type Updater struct {
	db        *DB
	urls      []string
	interval  time.Duration
	cachePath string
	authKey   string
	logf      func(format string, args ...any) // nil olabilir
	pageDelay time.Duration                    // USOM sayfaları arası pacing (test 0 yapar)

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
	// Kaynak adları ilk indirmeden önce de görünür (sayılar 0 kalır).
	sources := make([]FeedSource, len(urls))
	for i, u := range urls {
		sources[i] = FeedSource{Name: SourceName(u)}
	}
	return &Updater{
		db:        db,
		urls:      urls,
		interval:  interval,
		cachePath: cachePath,
		authKey:   os.Getenv(EnvAuthKey),
		logf:      logf,
		pageDelay: usomPageDelay,
		status:    FeedStatus{Enabled: true, URLs: urls, Sources: sources},
	}
}

// Start, önce disk cache'ini yükler (varsa — offline başlangıç), sonra
// arka planda ilk indirmeyi ve periyodik yenilemeyi başlatır.
func (u *Updater) Start() {
	if n, at, err := u.loadCache(); err == nil && n > 0 {
		u.setStatus(n, at, "")
		u.log("disk cache: %d IOC (indirme %s)", n, at.Format("2006-01-02 15:04"))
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
	sources := make([]FeedSource, 0, len(u.urls))
	var errs []string
	for _, url := range u.urls {
		src := FeedSource{Name: SourceName(url)}
		entries, err := u.fetch(url)
		if err != nil {
			src.Error = err.Error()
			errs = append(errs, fmt.Sprintf("%s: %v", src.Name, err))
		}
		for k, e := range entries {
			// Önce gelen feed öncelikli (ThreatFox notu daha zengin).
			if _, ok := merged[k]; !ok {
				merged[k] = e
				src.Count++
			}
		}
		sources = append(sources, src)
	}
	errText := strings.Join(errs, " · ")
	if len(merged) == 0 {
		u.mu.Lock()
		u.status.LastError = errText
		u.mu.Unlock()
		u.log("hiçbir feed indirilemedi (mevcut liste korunur): %s", errText)
		return
	}
	// Kısmi/hatalı tur (ör. USOM rate-limit'te yarıda kaldı) önceki iyi veriyi
	// ciddi şekilde (>%30) küçültüyorsa EZME: mevcut DB + cache korunur, bu tur
	// atlanır. Yalnız hata varken devreye girer; meşru küçülme (hata yok) geçer.
	u.mu.Lock()
	prevCount := u.status.Count
	u.mu.Unlock()
	if errText != "" && prevCount > 0 && len(merged)*10 < prevCount*7 {
		// Kısmi tur: EZME yerine BİRLEŞTİR — mevcut kayıtlar korunur, bu turun
		// yeni kayıtları (ör. yeni eklenen kaynaklar) eklenir. Böylece geçici
		// USOM hatası ne iyi veriyi düşürür ne de yeni kaynakları gizler.
		// (Bayat kayıt budaması yalnız sağlıklı turda yapılır.)
		for k, e := range u.db.SnapshotSource(SourceFeed) {
			if _, ok := merged[k]; !ok {
				merged[k] = e
			}
		}
		u.log("kısmi feed — mevcut veriyle birleştirildi (%d IOC, hata: %s)", len(merged), errText)
	}
	n := u.db.ReplaceSource(SourceFeed, merged)
	domains := 0
	for k := range merged {
		if net.ParseIP(k) == nil && !strings.Contains(k, "/") {
			domains++
		}
	}
	now := time.Now()
	u.mu.Lock()
	u.status.Count = n
	u.status.Domains = domains
	u.status.Sources = sources
	u.status.FetchedAt = now
	u.status.LastError = errText
	u.mu.Unlock()
	u.saveCache(merged, sources, now)
	if errText != "" {
		u.log("feed kısmen güncellendi: %d IOC — %d IP, %d domain (hata: %s)", n, n-domains, domains, errText)
	} else {
		u.log("feed güncellendi: %d IOC — %d IP, %d domain (%d kaynak)", n, n-domains, domains, len(u.urls))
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
		// USOM kısmi indirmesinde entries dolu olabilir — çağıran (refresh)
		// hem kısmi veriyi kullanır hem hatayı görür (kısmi tur işareti).
		return entries, err
	}
	if len(entries) == 0 {
		return nil, fmt.Errorf("feed boş döndü — biçim değişmiş olabilir")
	}
	return entries, nil
}

// fetchBody, tek bir HTTP GET yapıp gövdeyi sınırlı okur. HTTP 429'da
// (rate limit — USOM'un nginx'i uzun pencereli sınırlar) katlanan
// beklemeyle yeniden dener; feed arka plan işi olduğundan sabır ucuzdur.
func (u *Updater) fetchBody(url string) ([]byte, error) {
	const retries = 6
	for attempt := 0; ; attempt++ {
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
		if resp.StatusCode == http.StatusTooManyRequests && attempt < retries {
			resp.Body.Close()
			wait := 15 * time.Second << attempt
			if wait > 2*time.Minute {
				wait = 2 * time.Minute
			}
			time.Sleep(wait)
			continue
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
}

// fetchUSOMPages, ilk sayfası çözülmüş USOM feed'inin kalan sayfalarını
// indirir. Sayfa hatasında o ana kadarki kısmi sonuç kullanılır. Sayfalar
// arasında kısa beklenir; kalıcı 429'a karşı fetchBody zaten yeniden dener.
func (u *Updater) fetchUSOMPages(url string, first usomPage) (map[string]Entry, error) {
	const (
		maxPages           = 200 // güvenlik üst sınırı (per-page=5000 → 1M kayıt)
		maxConsecutiveFail = 3   // ardışık bu kadar sayfa hata verirse bırak
	)
	entries := map[string]Entry{}
	addUSOM(entries, first)
	seen := len(first.Models)
	consecFail := 0
	for page := 2; page <= maxPages && seen < first.TotalCount; page++ {
		time.Sleep(u.pageDelay)
		data, err := u.fetchBody(fmt.Sprintf("%s&page=%d", url, page))
		if err != nil {
			// Tek sayfa hatası TÜM feed'i düşürmez: bu sayfayı atla, sonrakini
			// dene. Yalnız üst üste birçok sayfa başarısız olursa (kalıcı
			// rate-limit) elde olanla dön. fetchBody 429'da zaten yeniden dener.
			if consecFail++; consecFail >= maxConsecutiveFail {
				return entries, fmt.Errorf("USOM sayfa %d'de durdu (%d ardışık hata): %w", page, consecFail, err)
			}
			continue
		}
		consecFail = 0
		var p usomPage
		if json.Unmarshal(data, &p) != nil || len(p.Models) == 0 {
			break // gerçek son sayfa (boş yanıt)
		}
		addUSOM(entries, p)
		seen += len(p.Models)
	}
	// Beklenen toplama ulaşamadıysak kısmi olduğunu bildir; çağıran (refresh)
	// bunu görüp iyi veriyi kısmi sonuçla ezmemeye karar verir.
	if seen < first.TotalCount {
		return entries, fmt.Errorf("USOM eksik: %d/%d kayıt", seen, first.TotalCount)
	}
	return entries, nil
}

// usomNotes: yüz binlerce kayıt aynı notu paylaşır — kritiklik başına tek
// string üretilir, her kayıt için ayrı Sprintf yapılmaz (bellek).
var usomNotes = func() [12]string {
	var n [12]string
	for i := range n {
		n[i] = fmt.Sprintf("USOM zararlı adres (kritiklik %d)", i)
	}
	return n
}()

// addUSOM, bir USOM sayfasının IP ve domain kayıtlarını haritaya işler.
// Kritiklik 1 (en yüksek) — 10 (en düşük): 8 ve üstü önem malicious,
// gerisi suspicious olarak eşlenir.
func addUSOM(entries map[string]Entry, p usomPage) {
	for _, m := range p.Models {
		if m.URL == "" || (m.Type != "ip" && m.Type != "domain") {
			continue
		}
		status := StatusMalicious
		if m.Criticality > 8 {
			status = StatusSuspicious
		}
		note := ""
		if m.Criticality >= 0 && m.Criticality < len(usomNotes) {
			note = usomNotes[m.Criticality]
		}
		entries[m.URL] = Entry{Status: status, Note: note}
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
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		cand := fields[0]
		// Hosts-file biçimi ("0.0.0.0 kotu.com" / "127.0.0.1 kotu.com"): asıl
		// IOC ikinci alandaki domain'dir, yönlendirme IP'si değil.
		if len(fields) >= 2 && net.ParseIP(cand) != nil {
			cand = fields[1]
		}
		if net.ParseIP(cand) != nil {
			entries[cand] = Entry{Status: meta.status, Note: meta.note}
			continue
		}
		// CIDR bloğu (firehol gibi netset listeleri) — aralık olarak saklanır.
		if _, _, err := net.ParseCIDR(cand); err == nil {
			entries[cand] = Entry{Status: meta.status, Note: meta.note}
			continue
		}
		// IP/CIDR değilse domain olarak dene (feed domain listeleri).
		if d := normalizeDomain(cand); validDomain(d) {
			entries[d] = Entry{Status: meta.status, Note: meta.note}
		}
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
func (u *Updater) saveCache(entries map[string]Entry, sources []FeedSource, at time.Time) {
	if u.cachePath == "" {
		return
	}
	// Kompakt yazım: yüz binlerce kayıtla girintili JSON dosyayı katlar.
	data, err := json.Marshal(cacheFile{FetchedAt: at, URLs: u.urls, Sources: sources, Entries: entries})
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

// loadCache, diskteki son feed kopyasını DB'ye işler ve durum sayaçlarını
// (domain sayısı, kaynak listesi) cache'ten geri kurar.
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
	n := u.db.ReplaceSource(SourceFeed, c.Entries)
	domains := 0
	for k := range c.Entries {
		if net.ParseIP(k) == nil && !strings.Contains(k, "/") {
			domains++
		}
	}
	u.mu.Lock()
	u.status.Domains = domains
	// Cache'teki sayıları YAPILANDIRILMIŞ kaynak listesine (NewUpdater'da kurulan
	// tüm URL'ler) işle — cache eski/az kaynak içerse bile yeni kaynaklar listede
	// kalır (sayıları ilk yenilemede dolar), cache 7 kaynağı 12'yi ezmez.
	for i := range u.status.Sources {
		for _, cs := range c.Sources {
			if cs.Name == u.status.Sources[i].Name {
				u.status.Sources[i].Count = cs.Count
				break
			}
		}
	}
	u.mu.Unlock()
	return n, c.FetchedAt, nil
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
