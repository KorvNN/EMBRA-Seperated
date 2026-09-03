// cmd/embra/main.go
package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"flag"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"embra/internal/api"
	"embra/internal/bus"
	"embra/internal/clog"
	"embra/internal/collector"
	"embra/internal/collector/execmon"
	"embra/internal/collector/tetragon"
	"embra/internal/correlate"
	"embra/internal/detect"
	"embra/internal/dnsmon"
	"embra/internal/ebpf"
	"embra/internal/hardening"
	"embra/internal/netmon"
	"embra/internal/noise"
	"embra/internal/novelty"
	"embra/internal/respond"
	"embra/internal/rules"
	"embra/internal/scoring"
	"embra/internal/store"
	"embra/internal/threat"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/cors"
)

// envEnabled, bir env değişkeninin "açık" değer taşıyıp taşımadığını söyler
// (1/true/on/yes — büyük/küçük harf duyarsız). Boş veya diğer değerler kapalı.
func envEnabled(key string) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "1", "true", "on", "yes":
		return true
	}
	return false
}

func scoringConfigFromEnv() (scoring.ModeConfig, error) {
	cfg := scoring.ModeConfig{Requested: scoring.ModeShadow, HealthWindow: 60 * time.Second}
	mode, err := scoring.ParseMode(os.Getenv("EMBRA_SCORING"))
	if err != nil {
		return cfg, err
	}
	cfg.Requested = mode
	if raw := strings.TrimSpace(os.Getenv("EMBRA_SCORING_HEALTH_WINDOW")); raw != "" {
		window, parseErr := time.ParseDuration(raw)
		if parseErr != nil || window <= 0 {
			return scoring.ModeConfig{Requested: scoring.ModeShadow, HealthWindow: 60 * time.Second},
				errors.New("EMBRA_SCORING_HEALTH_WINDOW pozitif duration olmalı (ör. 60s)")
		}
		cfg.HealthWindow = window
	}
	if raw := strings.TrimSpace(os.Getenv("EMBRA_SCORING_MAX_FP_MISMATCH_RATE")); raw != "" {
		rate, parseErr := strconv.ParseFloat(raw, 64)
		if parseErr != nil || rate < 0 || rate > 1 {
			return scoring.ModeConfig{Requested: scoring.ModeShadow, HealthWindow: 60 * time.Second},
				errors.New("EMBRA_SCORING_MAX_FP_MISMATCH_RATE 0..1 arasında olmalı")
		}
		cfg.MaxFPMismatchRate = rate
	}
	return cfg, nil
}

func requiredProbesHealthy(probes []ebpf.ProbeStatus) bool {
	for _, probe := range probes {
		if probe.Required && !probe.Attached {
			return false
		}
	}
	return true
}

// findBase, proje kökünü bulur: önce çalışma dizini, sonra binary'nin
// dizini ve bir üstü denenir (bin/ içinden çalıştırmayı destekler).
// EMBRA_HOME ayarlıysa doğrudan o kullanılır.
func findBase() string {
	if h := os.Getenv("EMBRA_HOME"); h != "" {
		return h
	}
	candidates := []string{"."}
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		candidates = append(candidates, dir, filepath.Dir(dir))
	}
	for _, c := range candidates {
		if _, err := os.Stat(filepath.Join(c, "configs", "rules.yaml")); err == nil {
			return c
		}
	}
	return "."
}

func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		// Hardening refresh en fazla 60 saniye sürebilir; cevap için pay bırak.
		WriteTimeout: 90 * time.Second,
		IdleTimeout:  60 * time.Second,
	}
}

func main() {
	// -events bayrağı: sudo env değişkenlerini sildiği için
	// (EMBRA_EVENT_LOG kaybolur) bayrak daha güvenilir bir yol.
	eventLog := flag.Bool("events", false, "her event'i terminale canlı bas")
	flag.Parse()

	clog.Banner("runtime observability + hardening")
	base := findBase()

	// 1. eBPF programını yükle
	objs, links, probeManifest, err := ebpf.LoadAndAttach()
	if err != nil {
		clog.Fatal("eBPF", err)
	}
	defer objs.Close()
	for _, l := range links {
		defer l.Close()
	}
	clog.OK("eBPF", "tracepoint'ler kernel'a bağlandı")

	// 2. Tehdit istihbaratını hazırla (canlı veri aşağıdaki feed'den gelir;
	// istenirse EMBRA_THREATLIST ile kullanıcı listesi eklenir).
	threats := threat.New()

	// 2.5. Event bus + kalıcı timeline store'u başlat. Tüm kaynaklar bus'a
	// yazar; store aboneliği event'leri SQLite'a kalıcılar.
	b := bus.New()
	dbPath := os.Getenv("EMBRA_DB")
	if dbPath == "" {
		dbPath = filepath.Join(base, "embra.db")
	}
	st, err := store.OpenSQLite(dbPath)
	if err != nil {
		clog.Fatal("Timeline", err)
	}
	defer st.Close()
	go func() {
		for ev := range b.Subscribe(1024) {
			if err := st.Append(ev); err != nil {
				clog.Errorf("Timeline", "event yazılamadı: %v", err)
			}
		}
	}()
	// Canlı event akışı: `-events` bayrağı (veya EMBRA_EVENT_LOG=1) ile
	// her event terminale de düşer (Tetragon'un getevents çıktısına
	// benzer). Varsayılan kapalıdır ki açılış çıktısı temiz kalsın.
	if *eventLog || os.Getenv("EMBRA_EVENT_LOG") == "1" {
		go func() {
			for ev := range b.Subscribe(1024) {
				kind := strings.ToUpper(strings.TrimPrefix(ev.Type, "process_"))
				clog.Event(kind, ev.Severity, "pid=%d %s %s", ev.PID, ev.Comm, ev.Message)
			}
		}()
		clog.OK("EventLog", "canlı event akışı terminale basılıyor (-events)")
	}

	// Retention: 7 günden ya da 500 bin satırdan eskisini periyodik temizle.
	go func() {
		t := time.NewTicker(10 * time.Minute)
		defer t.Stop()
		for range t.C {
			if err := st.Prune(7*24*time.Hour, 500_000); err != nil {
				clog.Errorf("Timeline", "retention hatası: %v", err)
			}
		}
	}()
	clog.OK("Timeline", "%s · 7g/500K retention", dbPath)

	// 2.6. Kural config'i erken yüklenir: hem rules engine (adım 4) hem
	// de gürültü bastırıcının penceresi (2.7) buradan okur.
	cfg, err := rules.Load(filepath.Join(base, "configs", "rules.yaml"))
	if err != nil {
		clog.Warn("Rules", "kural dosyası yüklenemedi, statik kurallar devre dışı: %v", err)
		cfg = nil
	}

	// 2.65. Threat-intel feed: binary kendi kendini besler — açılışta önce
	// disk cache'i (threatfeed.json) yüklenir, arka planda abuse.ch Feodo
	// Tracker'dan (JSON) tazesi iner ve periyodik yenilenir. Lookup'lar
	// lokaldir; hiçbir bağlantı hedefi dışarı gönderilmez.
	feedInterval := time.Duration(0) // 0 → NewUpdater varsayılanı (6 saat)
	feedURL := ""
	feedOn := true
	if cfg != nil {
		if h := cfg.ThreatFeed.IntervalHours; h < 0 {
			feedOn = false
		} else if h > 0 {
			feedInterval = time.Duration(h) * time.Hour
		}
		feedURL = cfg.ThreatFeed.URL
	}
	var feed *threat.Updater
	if feedOn {
		feed = threat.NewUpdater(threats, feedURL, feedInterval,
			filepath.Join(base, "threatfeed.json"),
			func(format string, args ...any) { clog.Info("Threat", format, args...) })
		feed.Start()
		clog.OK("Threat", "feed devrede — %d kaynak", len(feed.Status().URLs))
	} else {
		clog.Info("Threat", "feed kapalı — yalnız EMBRA_THREATLIST varsa kullanılır (%d IOC)", threats.Count())
	}

	// 2.7. Tekrarlayan telemetri bastırıcısı: collector'lar bus'a bu
	// filtreden geçerek yazar. Alarmlar bastırılmaz; pencere
	// configs/rules.yaml → noise.window_seconds ile ayarlanır.
	noiseWindow := 60 * time.Second
	if cfg != nil {
		if s := cfg.Noise.WindowSeconds; s < 0 {
			noiseWindow = 0 // negatif = filtre kapalı
		} else if s > 0 {
			noiseWindow = time.Duration(s) * time.Second
		}
	}
	sup := noise.New(noiseWindow, b.Publish)
	if noiseWindow > 0 {
		clog.OK("Noise", "tekrar bastırıcı devrede (%s)", noiseWindow)
	} else {
		clog.Info("Noise", "tekrar bastırıcı kapalı (noise.window_seconds < 0)")
	}

	// 3. Network monitor'ü başlat (ring buffer okuyucusu)
	nm, err := netmon.New(objs.ConnEvents, threats, sup.Publish)
	if err != nil {
		clog.Fatal("Netmon", err)
	}
	defer nm.Close()
	go nm.Run()
	clog.OK("Netmon", "connect izleniyor")

	// 3.1. DNS görünürlüğü: UDP/53 paketleri dinlenir, sorgulanan domain'ler
	// feed'in domain IOC'leriyle lokal eşleştirilir; zararlı domain'in
	// çözdüğü IP'ler DB'ye işlenir (sonraki bağlantı PID'li işaretlenir).
	dm := dnsmon.New(threats, sup.Publish)
	if err := dm.Start(); err != nil {
		clog.Info("DNSmon", "DNS izleme başlatılamadı: %v", err)
	} else {
		defer dm.Close()
		clog.OK("DNSmon", "DNS sorguları izleniyor")
	}

	// 3.15. Novelty store kalıcılık/API/health'i sunar; aşağıdaki shadow
	// scorer aynı instance'ı execmon kimlik akışına bağlar.
	noveltyPath := strings.TrimSpace(os.Getenv("EMBRA_NOVELTY_STORE"))
	if noveltyPath == "" {
		if defaultPath, pathErr := novelty.DefaultPath(); pathErr != nil {
			clog.Warn("Novelty", "kalıcılık yolu belirlenemedi: %v — bellek-içi çalışıyor", pathErr)
		} else {
			noveltyPath = defaultPath
		}
	}
	noveltyStore := novelty.New(novelty.Config{PersistPath: noveltyPath})
	defer func() {
		if err := noveltyStore.Close(); err != nil {
			clog.Errorf("Novelty", "store kapanış/flush hatası: %v", err)
		}
	}()
	noveltyHealth := noveltyStore.Health()
	if noveltyHealth.Status == "error" || noveltyHealth.Status == "corrupt" {
		clog.Warn("Novelty", "store %s: %s", noveltyHealth.Status, noveltyHealth.Error)
	} else if noveltyHealth.Persisted {
		clog.OK("Novelty", "store hazır: %s", noveltyPath)
	} else {
		clog.Info("Novelty", "bellek-içi store hazır")
	}

	// 3.2. Process yaşam döngüsü collector'ı (exec/exit, binary path dahil).
	// Varsayılan shadow'dur. EMBRA_SCORING=active istendiğinde controller önce
	// temiz rolling-health penceresini bekler; bütünlük kaybında oturumluk
	// fallback latch ile canonical severity'yi korumaya döner.
	scoringCfg, scoringCfgErr := scoringConfigFromEnv()
	if scoringCfgErr != nil {
		clog.Warn("Scoring", "%v — güvenli varsayılan shadow kullanılacak", scoringCfgErr)
	}
	scoringMode := scoring.NewModeController(scoringCfg)
	scorer := scoring.New(noveltyStore, scoringMode)
	em, err := execmon.New(objs.ProcEvents, objs.SecEvents, sup.Publish, scorer)
	if err != nil {
		clog.Fatal("Execmon", err)
	}
	defer em.Close()

	ringbufDrops := func() uint64 {
		proc, conn := ebpf.ReadRingbufDrops(objs)
		return proc + conn
	}
	scoringSnapshot := func() scoring.HealthSnapshot {
		netReads, netDecodes := nm.Stats()
		execReads, execDecodes := em.Stats()
		fpTotal, _, fpMismatch, _, _, _ := em.FingerprintStats()
		noveltyStatus := noveltyStore.Health()
		return scoring.HealthSnapshot{
			RequiredProbesHealthy: requiredProbesHealthy(probeManifest),
			NoveltyStatus:         noveltyStatus.Status, NoveltyPersisted: noveltyStatus.Persisted,
			DroppedDeliveries: b.Dropped(), ReadErrors: netReads + execReads,
			DecodeErrors: netDecodes + execDecodes, RingbufDrops: ringbufDrops(),
			FingerprintTotal: fpTotal, FingerprintMismatch: fpMismatch,
		}
	}
	gateCtx, gateCancel := context.WithCancel(context.Background())
	defer gateCancel()
	go scoringMode.Run(gateCtx, time.Second, scoringSnapshot)
	go em.Run()
	clog.OK("Execmon", "exec/exit izleniyor")
	if scoringCfg.Requested == scoring.ModeActive {
		clog.Warn("Scoring", "ACTIVE istendi — %s temiz sağlık penceresi boyunca shadow warming", scoringCfg.HealthWindow)
	} else {
		clog.OK("Scoring", "novelty shadow modu devrede — canonical severity korunuyor")
	}
	go func() {
		previous := scoringMode.Status().State
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-gateCtx.Done():
				return
			case <-ticker.C:
				status := scoringMode.Status()
				if status.State == previous {
					continue
				}
				previous = status.State
				if status.State == scoring.StateActive {
					clog.Warn("Scoring", "ACTIVE — canonical severity novelty skoruyla değiştiriliyor")
				} else if status.State == scoring.StateFallback {
					clog.Errorf("Scoring", "FALLBACK → shadow (oturumluk): %s", status.Reason)
				}
			}
		}
	}()

	// 3.5. Tetragon adapter'ı (runtime bağımlılığı; kuruluysa bağlanır).
	// Export dosyası henüz yoksa adapter arka planda bekler ve dosya
	// oluştuğunda kendiliğinden bağlanır.
	tetraLog := os.Getenv("EMBRA_TETRAGON_LOG")
	if tetraLog == "" {
		tetraLog = tetragon.DefaultExportPath
	}
	tg := tetragon.New(tetraLog, sup.Publish)
	tg.Start()
	defer tg.Close()
	// Tetragon opsiyoneldir; yalnız gerçekten bir export akışı varsa loglanır
	// (yoksa satır gürültüdür — export belirince otomatik bağlanır).
	if _, err := os.Stat(tetraLog); err == nil {
		clog.OK("Tetragon", "export izleniyor: %s", tetraLog)
	}

	// 4. Rules engine'i başlat (statik process profilleri + LOLBin)
	// (cfg adım 2.6'da yüklendi)
	engine := rules.New(cfg)
	engine.SetPublisher(b.Publish)
	engine.Start(10*time.Second, func() []rules.ProcessProfile {
		nodes := collector.FlatList(objs)
		profiles := make([]rules.ProcessProfile, 0, len(nodes))
		for _, n := range nodes {
			profiles = append(profiles, rules.ProcessProfile{
				PID:      n.PID,
				Name:     n.Name,
				User:     n.User,
				Syscalls: n.Syscalls,
			})
		}
		return profiles
	}, nil)
	if cfg != nil {
		clog.OK("Rules", "%d profil · %d LOLBin", len(cfg.Profiles), len(cfg.Lolbins))
	}

	// 4.5. Sigma tespit motoru: configs/sigma altındaki kuralları
	// yükler, bus'a abone olur ve eşleşmeleri alarm event'i olarak geri
	// yayınlar (timeline + UI aynı akıştan görür). Kural yoksa motor
	// sessizce devre dışı kalır — collector'ları etkilemez.
	sigmaDir := filepath.Join(base, "configs", "sigma")
	sigmaRules, sigmaFilters, err := detect.LoadDir(sigmaDir)
	if err != nil {
		clog.Warn("Detect", "Sigma kuralları/filtreleri yüklenemedi (%s): %v", sigmaDir, err)
	}
	if len(sigmaRules) > 0 {
		sigmaEngine := detect.NewEngine(sigmaRules, sigmaFilters)
		alertPublish := scoring.VetoingPublisher(noveltyStore, b.Publish)
		det := detect.NewDetector(sigmaEngine, alertPublish)
		go det.Run(b.Subscribe(1024))
		if sigmaEngine.Filters() > 0 {
			clog.OK("Detect", "%d Sigma kuralı, %d filtre", sigmaEngine.Len(), sigmaEngine.Filters())
		} else {
			clog.OK("Detect", "%d Sigma kuralı", sigmaEngine.Len())
		}
	} else {
		clog.Info("Detect", "Sigma kuralı yok (%s) — tespit motoru devre dışı", sigmaDir)
	}

	// 4.6. Korelasyon katmanı: tek-event Sigma'nın göremediği çok-adımlı
	// desenler (memfd→exec dosyasız yürütme, ters kabuk zinciri) — zaman
	// penceresi + süreç soyağacıyla. Alarmlar aynı akışa (bus) düşer.
	cor := correlate.New(0, scoring.VetoingPublisher(noveltyStore, b.Publish))
	go cor.Run(b.Subscribe(1024))
	clog.OK("Correlate", "korelasyon devrede — 6 zincir")

	// 4.7. Opt-in oto-tepki: yüksek-güven sinyallerde (correlation zincirleri
	// + mass_delete) süreci SIGSTOP ile dondurur. Responder her zaman kurulur
	// ama başlangıç durumu KAPALIDIR — "izler ve önerir" felsefesinin bilinçli,
	// kullanıcı onaylı istisnası. EMBRA_AUTO_SUSPEND başlangıç değerini verir;
	// çalışma anında Ayarlar'dan açılıp kapatılabilir. Öldürme değil dondurma:
	// yanlış pozitif panelden resume ile geri döndürülebilir.
	resp := respond.New(func(pid int) error {
		return api.SignalPID(pid, syscall.SIGSTOP)
	}, b.Publish)
	resp.SetEnabled(envEnabled("EMBRA_AUTO_SUSPEND"))
	go resp.Run(b.Subscribe(1024))
	if resp.Enabled() {
		clog.Warn("Respond", "OTO-TEPKI AÇIK — yüksek-güven sinyalde süreç dondurulur (SIGSTOP); Ayarlar'dan kapatılabilir")
	} else {
		clog.OK("Respond", "oto-tepki kapalı — Ayarlar'dan açılır")
	}

	// 5. Hardening scanner'ı başlat (SUID/SGID, SSH, açık portlar)
	scanner := hardening.New()
	scanner.Start(5*time.Minute, nil)
	clog.OK("Hardening", "ilk tarama arka planda (5dk periyot)")

	// 6. Aksiyon uçları için kimlik doğrulama token'ı
	token := os.Getenv("EMBRA_TOKEN")
	if token == "" {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			clog.Fatal("Token", err)
		}
		token = hex.EncodeToString(buf)
		clog.Warn("Token", "EMBRA_TOKEN ayarlı değil — oturumluk token üretildi (arayüzdeki token alanına yapıştırın):")
		clog.TokenBox(token)
	} else {
		clog.OK("Token", "aksiyon uçları için ortamdaki EMBRA_TOKEN kullanılıyor")
	}

	// 7. HTTP Sunucusunu başlat
	r := chi.NewRouter()
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins: []string{"*"},
		AllowedMethods: []string{"GET", "POST", "OPTIONS"},
		AllowedHeaders: []string{"Content-Type", "Authorization", "X-EMBRA-Token"},
	}))

	// Salt-okunur API rotaları (token gerektirmez)
	r.Get("/api/health", api.HealthHandler(b, probeManifest, ringbufDrops, noveltyStore, scoringMode, nm, em))
	r.Get("/api/tree", api.TreeHandler(objs))
	r.Get("/api/connections", api.ConnectionsHandler(nm))
	r.Get("/api/alerts", api.AlertsHandler(engine))
	r.Get("/api/events", api.EventsHandler(st))
	r.Get("/api/novelty", api.NoveltyHandler(noveltyStore))
	r.Get("/api/hardening", api.HardeningHandler(scanner))
	r.Get("/api/system", api.SystemHandler())
	r.Get("/api/threat", api.ThreatHandler(threats, feed))
	r.Get("/api/threat/lookup", api.ThreatLookupHandler(threats))
	r.Get("/api/respond", api.RespondStatusHandler(resp))

	// Aksiyon (Kısıtla) katmanı — POST, token korumalı
	r.Group(func(pr chi.Router) {
		pr.Use(api.RequireToken(token))
		pr.Post("/api/kill", api.KillHandler())
		pr.Post("/api/suspend", api.SuspendHandler())
		pr.Post("/api/resume", api.ResumeHandler())
		pr.Post("/api/alerts/clear", api.ClearAlertsHandler(st))
		pr.Post("/api/respond/enable", api.RespondEnableHandler(resp))
		pr.Post("/api/novelty/approve", api.NoveltyApproveHandler(noveltyStore))
		pr.Post("/api/novelty/unapprove", api.NoveltyUnapproveHandler(noveltyStore))
		pr.Post("/api/novelty/reset", api.NoveltyResetHandler(noveltyStore))
	})

	// Frontend statik dosyalarını (Next.js export çıktısı) kökte (/) yayınla.
	// Çıktıyı üretmek için: cd frontend && npm install && npm run build
	fs := http.FileServer(http.Dir(filepath.Join(base, "frontend", "out")))
	r.Handle("/*", fs)

	// Dinleme adresi (varsayılan tüm arayüzler; yalnız yerel için
	// EMBRA_ADDR=127.0.0.1:8080 verilebilir).
	addr := os.Getenv("EMBRA_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	display := addr
	if strings.HasPrefix(display, ":") {
		display = "localhost" + display
	}
	clog.Ready("http://" + display)
	srv := newHTTPServer(addr, r)
	errCh := make(chan error, 1)
	go func() { errCh <- srv.ListenAndServe() }()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	select {
	case sig := <-sigCh:
		clog.Info("Shutdown", "%s alındı — bağlantılar kapatılıyor", sig)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			clog.Errorf("HTTP", "graceful shutdown tamamlanamadı: %v", err)
			// Deadline aşılırsa errCh'yi ve kalan bağlantıları kesin kapat.
			_ = srv.Close()
		}
		if err := <-errCh; err != nil && !errors.Is(err, http.ErrServerClosed) {
			clog.Errorf("HTTP", "sunucu kapanış hatası: %v", err)
		}
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			// main'den normal dönüş defer'lerin (DB/eBPF/socket) çalışmasını sağlar.
			clog.Errorf("HTTP", "sunucu durdu: %v", err)
		}
	}
}
