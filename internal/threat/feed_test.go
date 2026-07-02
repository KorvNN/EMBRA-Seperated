package threat

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

const sampleFeed = `[
  {"ip_address":"203.0.113.10","port":443,"status":"online","malware":"QakBot","first_seen_utc":"2026-07-01 10:00:00"},
  {"ip_address":"203.0.113.11","port":447,"status":"offline","malware":"Emotet","first_seen_utc":"2026-06-01 09:00:00"},
  {"ip_address":"not-an-ip","port":1,"status":"online","malware":"X","first_seen_utc":""}
]`

func newFeedServer(t *testing.T, body string, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(status)
		w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestFeedFetchAndStatus(t *testing.T) {
	srv := newFeedServer(t, sampleFeed, http.StatusOK)
	db := New()
	u := NewUpdater(db, srv.URL, time.Hour, "", nil)

	u.refresh()

	if got := db.Lookup("203.0.113.10"); got != StatusMalicious {
		t.Fatalf("online C2 malicious olmalıydı: %s", got)
	}
	if got := db.Lookup("203.0.113.11"); got != StatusSuspicious {
		t.Fatalf("offline C2 suspicious olmalıydı: %s", got)
	}
	if note := db.Note("203.0.113.10"); note != "Feodo C2: QakBot" {
		t.Fatalf("beklenmeyen not: %q", note)
	}
	s := u.Status()
	if s.Count != 2 || s.LastError != "" {
		t.Fatalf("beklenmeyen durum: %+v", s)
	}
}

const sampleThreatFox = `{
  "1847818": [{"ioc_value":"78.17.212.136:443","ioc_type":"ip:port","threat_type":"botnet_cc","malware_printable":"Cobalt Strike","confidence_level":75}],
  "1847817": [{"ioc_value":"59.110.23.216:8181","ioc_type":"ip:port","threat_type":"botnet_cc","malware_printable":"Sliver","confidence_level":40}],
  "1847816": [{"ioc_value":"evil.example.com","ioc_type":"domain","threat_type":"botnet_cc","malware_printable":"X","confidence_level":90}]
}`

func TestThreatFoxParse(t *testing.T) {
	srv := newFeedServer(t, sampleThreatFox, http.StatusOK)
	db := New()
	u := NewUpdater(db, srv.URL, time.Hour, "", nil)
	u.refresh()

	if got := db.Lookup("78.17.212.136"); got != StatusMalicious {
		t.Fatalf("yüksek güvenli IOC malicious olmalıydı: %s", got)
	}
	if got := db.Lookup("59.110.23.216"); got != StatusSuspicious {
		t.Fatalf("düşük güvenli IOC suspicious olmalıydı: %s", got)
	}
	if note := db.Note("78.17.212.136"); note != "ThreatFox: Cobalt Strike (botnet_cc)" {
		t.Fatalf("beklenmeyen not: %q", note)
	}
	if s := u.Status(); s.Count != 2 {
		t.Fatalf("domain tipli IOC atlanmalıydı: %+v", s)
	}
}

func TestMultiFeedMergePartialFailure(t *testing.T) {
	good := newFeedServer(t, sampleFeed, http.StatusOK)
	bad := newFeedServer(t, "", http.StatusInternalServerError)
	db := New()
	u := NewUpdater(db, "", time.Hour, "", nil)
	u.urls = []string{bad.URL, good.URL} // biri çöker, diğeri çalışır

	u.refresh()

	if got := db.Lookup("203.0.113.10"); got != StatusMalicious {
		t.Fatalf("sağlam feed işlenmeliydi: %s", got)
	}
	s := u.Status()
	if s.Count != 2 || s.LastError == "" {
		t.Fatalf("kısmi başarı: sayı + hata birlikte beklenirdi: %+v", s)
	}
}

func TestFeedReplaceDropsStaleEntries(t *testing.T) {
	srv := newFeedServer(t, sampleFeed, http.StatusOK)
	db := New()
	// Önceki feed turundan kalan, artık listede olmayan IP.
	db.ReplaceSource(SourceFeed, map[string]Entry{
		"198.51.100.99": {Status: StatusMalicious, Note: "eski C2"},
	})
	u := NewUpdater(db, srv.URL, time.Hour, "", nil)
	u.refresh()

	if got := db.Lookup("198.51.100.99"); got != StatusClean {
		t.Fatalf("feed'den düşen IP temizlenmeliydi: %s", got)
	}
	if got := db.Lookup("203.0.113.10"); got != StatusMalicious {
		t.Fatalf("yeni feed girdisi kaybolmuş: %s", got)
	}
}

func TestFeedErrorKeepsExisting(t *testing.T) {
	srv := newFeedServer(t, "sunucu hatası", http.StatusInternalServerError)
	db := New()
	db.ReplaceSource(SourceFeed, map[string]Entry{
		"198.51.100.5": {Status: StatusMalicious},
	})
	u := NewUpdater(db, srv.URL, time.Hour, "", nil)
	u.refresh()

	if got := db.Lookup("198.51.100.5"); got != StatusMalicious {
		t.Fatalf("hata durumunda mevcut liste korunmalıydı: %s", got)
	}
	if s := u.Status(); s.LastError == "" {
		t.Fatal("durumda hata mesajı bekleniyordu")
	}
}

func TestFeedAuthErrorMessage(t *testing.T) {
	srv := newFeedServer(t, "", http.StatusUnauthorized)
	db := New()
	u := NewUpdater(db, srv.URL, time.Hour, "", nil)
	u.refresh()
	s := u.Status()
	if !strings.Contains(s.LastError, "Auth-Key") || !strings.Contains(s.LastError, EnvAuthKey) {
		t.Fatalf("auth hatası yönlendirme içermeli: %q", s.LastError)
	}
}

func TestFeedCacheRoundtrip(t *testing.T) {
	srv := newFeedServer(t, sampleFeed, http.StatusOK)
	cache := filepath.Join(t.TempDir(), "threatfeed.json")

	// İlk süreç: indir + cache'e yaz.
	db1 := New()
	u1 := NewUpdater(db1, srv.URL, time.Hour, cache, nil)
	u1.refresh()
	if _, err := os.Stat(cache); err != nil {
		t.Fatalf("cache yazılmamış: %v", err)
	}

	// "Restart": yeni DB, ağ yokken cache'ten yükle.
	db2 := New()
	u2 := NewUpdater(db2, "http://127.0.0.1:1/olmayan", time.Hour, cache, nil)
	n, at, err := u2.loadCache()
	if err != nil || n != 2 {
		t.Fatalf("cache yüklenemedi: n=%d err=%v", n, err)
	}
	if at.IsZero() {
		t.Fatal("cache zaman damgası boş")
	}
	if got := db2.Lookup("203.0.113.10"); got != StatusMalicious {
		t.Fatalf("cache'ten yüklenen IP malicious olmalıydı: %s", got)
	}
	if note := db2.Note("203.0.113.11"); note != "Feodo C2: Emotet (offline)" {
		t.Fatalf("cache notu bozulmuş: %q", note)
	}
}

func TestStaticListSurvivesFeedReplace(t *testing.T) {
	db := New()
	// Kullanıcı statik listesi (EMBRA_THREATLIST) yükle.
	f := filepath.Join(t.TempDir(), "list.txt")
	if err := os.WriteFile(f, []byte("198.51.100.7\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := db.LoadFile(f); err != nil {
		t.Fatal(err)
	}
	static := db.Count()
	if static == 0 {
		t.Fatal("statik kayıt yüklenmeliydi")
	}
	db.ReplaceSource(SourceFeed, map[string]Entry{
		"203.0.113.50": {Status: StatusMalicious},
	})
	db.ReplaceSource(SourceFeed, map[string]Entry{}) // feed boşaldı
	if db.Count() != static {
		t.Fatalf("statik kayıtlar feed değişiminden etkilenmemeliydi: %d != %d", db.Count(), static)
	}
}

const sampleUSOM = `{"totalCount":3,"count":3,"models":[
  {"id":1,"url":"212.8.248.104","type":"ip","criticality_level":8},
  {"id":2,"url":"91.92.40.118","type":"ip","criticality_level":9},
  {"id":3,"url":"kotu.example.com","type":"domain","criticality_level":5}
]}`

func TestUSOMParse(t *testing.T) {
	srv := newFeedServer(t, sampleUSOM, http.StatusOK)
	db := New()
	u := NewUpdater(db, srv.URL, time.Hour, "", nil)
	u.refresh()

	if got := db.Lookup("212.8.248.104"); got != StatusMalicious {
		t.Fatalf("kritiklik 8 malicious olmalıydı: %s", got)
	}
	if got := db.Lookup("91.92.40.118"); got != StatusSuspicious {
		t.Fatalf("kritiklik 9 suspicious olmalıydı: %s", got)
	}
	if s := u.Status(); s.Count != 3 || s.Domains != 1 {
		t.Fatalf("2 IP + 1 domain beklenirdi: %+v", s)
	}
	if note := db.Note("212.8.248.104"); !strings.Contains(note, "USOM") {
		t.Fatalf("beklenmeyen not: %q", note)
	}
	if st, _ := db.LookupDomain("kotu.example.com"); st != StatusMalicious {
		t.Fatalf("domain kaydı bulunmalıydı: %s", st)
	}
	if st, note := db.LookupDomain("cdn.KOTU.example.com."); st != StatusMalicious || note == "" {
		t.Fatalf("alt alan adı üst kayıtla eşleşmeliydi: %s %q", st, note)
	}
	if st, _ := db.LookupDomain("example.com"); st != StatusClean {
		t.Fatalf("üst alan adı alt kayıtla eşleşmemeliydi: %s", st)
	}
}

const samplePlainText = `# saldırgan IP listesi
1.2.3.4
5.6.7.8

çöp satır
999.999.1.1
`

func TestPlainTextFeed(t *testing.T) {
	srv := newFeedServer(t, samplePlainText, http.StatusOK)
	db := New()
	u := NewUpdater(db, srv.URL, time.Hour, "", nil)
	u.refresh()

	if got := db.Lookup("1.2.3.4"); got != StatusSuspicious {
		t.Fatalf("bilinmeyen host suspicious olmalıydı: %s", got)
	}
	if s := u.Status(); s.Count != 2 {
		t.Fatalf("yorum/çöp satırlar atlanmalıydı: %+v", s)
	}
	if note := db.Note("5.6.7.8"); note == "" {
		t.Fatalf("bilinmeyen host için not olarak host adı beklenirdi")
	}
}

func TestCacheRestoresCounters(t *testing.T) {
	dir := t.TempDir() + "/threatfeed.json"
	srv := newFeedServer(t, sampleUSOM, http.StatusOK)
	u1 := NewUpdater(New(), srv.URL, time.Hour, dir, nil)
	u1.refresh()

	// "Restart": yeni updater cache'ten yükler; domain ve kaynak sayaçları
	// taze indirme beklemeden dolu olmalı.
	u2 := NewUpdater(New(), srv.URL, time.Hour, dir, nil)
	n, _, err := u2.loadCache()
	if err != nil || n != 3 {
		t.Fatalf("cache yüklenemedi: n=%d err=%v", n, err)
	}
	s := u2.Status()
	if s.Domains != 1 {
		t.Fatalf("domain sayacı cache'ten kurulmalıydı: %+v", s)
	}
	if len(s.Sources) == 0 || s.Sources[0].Count != 3 {
		t.Fatalf("kaynak sayaçları cache'ten kurulmalıydı: %+v", s.Sources)
	}
}

// usomPageBody, verilen sayfa için USOM JSON'u üretir (perPage=2).
func usomPageBody(totalCount, page int) string {
	const perPage = 2
	start := (page - 1) * perPage
	var models []string
	for i := 0; i < perPage && start+i < totalCount; i++ {
		models = append(models, fmt.Sprintf(
			`{"url":"d%d.example.com","type":"domain","criticality_level":5}`, start+i))
	}
	return fmt.Sprintf(`{"totalCount":%d,"count":%d,"models":[%s]}`,
		totalCount, len(models), strings.Join(models, ","))
}

func pageParam(r *http.Request) int {
	if p := r.URL.Query().Get("page"); p != "" {
		n, _ := strconv.Atoi(p)
		return n
	}
	return 1
}

// TestUSOMResilientPagination: ortadaki bir sayfa hata verse bile diğer
// sayfalar toplanır (eski davranış TÜM feed'i düşürüyordu).
func TestUSOMResilientPagination(t *testing.T) {
	const total = 8 // 4 sayfa (perPage=2)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if pageParam(r) == 3 { // 3. sayfa kalıcı hata (429 değil → hızlı)
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, usomPageBody(total, pageParam(r)))
	}))
	defer srv.Close()

	db := New()
	u := NewUpdater(db, srv.URL+"?type=domain", time.Hour, "", nil)
	u.pageDelay = 0
	u.refresh()

	// 3. sayfa atlandı (2 kayıt kayıp), diğer 3 sayfa toplandı = 6/8.
	if got := db.Count(); got != 6 {
		t.Fatalf("hatalı sayfa atlanıp diğerleri toplanmalıydı: %d (beklenen 6)", got)
	}
}

// TestPartialFeedDoesNotClobber: kısmi/hatalı tur önceki iyi veriyi ezmemeli.
func TestPartialFeedDoesNotClobber(t *testing.T) {
	const total = 8
	var failFrom int32 = 999 // başta hata yok
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if int32(pageParam(r)) >= atomic.LoadInt32(&failFrom) {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		fmt.Fprint(w, usomPageBody(total, pageParam(r)))
	}))
	defer srv.Close()

	db := New()
	u := NewUpdater(db, srv.URL+"?type=domain", time.Hour, "", nil)
	u.pageDelay = 0
	u.refresh()
	if db.Count() != total {
		t.Fatalf("ilk tam tur %d kayıt yüklemeliydi: %d", total, db.Count())
	}

	// 2. sayfadan itibaren hata → kısmi tur yalnız 2/8 getirir; %30'dan fazla
	// küçülme + hata olduğundan mevcut 8 kayıt KORUNMALI.
	atomic.StoreInt32(&failFrom, 2)
	u.refresh()
	if got := db.Count(); got != total {
		t.Fatalf("kısmi tur iyi veriyi ezdi: %d (beklenen %d korunur)", got, total)
	}
}

// TestPlainTextMixedFormats: düz metin parser'ı IP, domain ve hosts-file
// ("0.0.0.0 domain") satırlarını alır; bozuk IP ve çöp atılır.
func TestPlainTextMixedFormats(t *testing.T) {
	body := "# başlık\n" +
		"9.9.9.9\n" + // düz IP
		"evil.example.com\n" + // düz domain
		"0.0.0.0 malware.example.net\n" + // hosts-file → domain alınır
		"127.0.0.1 c2.example.org\n" + // hosts-file → domain alınır
		"999.999.1.1\n" + // bozuk IP → atlanır
		"çöp satır\n" // çöp → atlanır
	srv := newFeedServer(t, body, http.StatusOK)
	db := New()
	u := NewUpdater(db, srv.URL, time.Hour, "", nil)
	u.refresh()

	if got := db.Lookup("9.9.9.9"); got == StatusClean {
		t.Fatal("düz IP alınmalıydı")
	}
	for _, d := range []string{"evil.example.com", "malware.example.net", "c2.example.org"} {
		if st, _ := db.LookupDomain(d); st == StatusClean {
			t.Fatalf("domain alınmalıydı: %s", d)
		}
	}
	// hosts-file yönlendirme IP'si (0.0.0.0/127.0.0.1) IOC olarak alınmamalı.
	if got := db.Lookup("0.0.0.0"); got != StatusClean {
		t.Fatal("hosts-file sink IP'si (0.0.0.0) IOC sayılmamalıydı")
	}
	// 1 IP + 3 domain = 4; bozuk IP ve çöp elenmeli.
	if s := u.Status(); s.Count != 4 || s.Domains != 3 {
		t.Fatalf("1 IP + 3 domain beklenirdi: %+v", s)
	}
}

// TestCIDRLookup: CIDR bloğu içindeki IP eşleşir, dışındaki eşleşmez; kaynak
// boşalınca blok temizlenir.
func TestCIDRLookup(t *testing.T) {
	db := New()
	db.ReplaceSource(SourceFeed, map[string]Entry{
		"185.220.0.0/16": {Status: StatusMalicious, Note: "test blok"},
		"9.9.9.9":        {Status: StatusMalicious},
	})
	if got := db.Lookup("185.220.101.5"); got != StatusMalicious {
		t.Fatalf("CIDR içindeki IP eşleşmeliydi: %s", got)
	}
	if note := db.Note("185.220.101.5"); note != "test blok" {
		t.Fatalf("CIDR notu dönmeliydi: %q", note)
	}
	if got := db.Lookup("8.8.8.8"); got != StatusClean {
		t.Fatalf("blok dışı IP temiz olmalıydı: %s", got)
	}
	if got := db.Lookup("9.9.9.9"); got != StatusMalicious {
		t.Fatal("tekil IP hâlâ eşleşmeli")
	}
	// CIDR IP uzayı sayılır (domain değil).
	if ips, domains := db.Counts(); ips != 2 || domains != 0 {
		t.Fatalf("CIDR + IP = 2 ip, 0 domain beklenirdi: %d/%d", ips, domains)
	}
	// Kaynak boşalınca blok gider.
	db.ReplaceSource(SourceFeed, map[string]Entry{})
	if got := db.Lookup("185.220.101.5"); got != StatusClean {
		t.Fatal("kaynak boşalınca CIDR bloğu temizlenmeliydi")
	}
}

// TestNetsetCIDRFeed: düz metin netset feed'i (CIDR + IP satırları) işlenir.
func TestNetsetCIDRFeed(t *testing.T) {
	body := "# firehol level1\n1.10.16.0/20\n2.2.2.2\nçöp\n"
	srv := newFeedServer(t, body, http.StatusOK)
	db := New()
	u := NewUpdater(db, srv.URL, time.Hour, "", nil)
	u.refresh()

	if got := db.Lookup("1.10.16.5"); got == StatusClean {
		t.Fatal("CIDR bloğundaki IP eşleşmeliydi")
	}
	if got := db.Lookup("2.2.2.2"); got == StatusClean {
		t.Fatal("tekil IP eşleşmeliydi")
	}
	if got := db.Lookup("8.8.8.8"); got != StatusClean {
		t.Fatal("blok dışı IP temiz kalmalıydı")
	}
}
