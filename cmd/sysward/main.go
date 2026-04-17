// cmd/sysward/main.go
package main

import (
	"crypto/rand"
	"encoding/hex"
	"log"
	"net/http"
	"os"
	"time"

	"sysward/internal/api"
	"sysward/internal/collector"
	"sysward/internal/ebpf"
	"sysward/internal/hardening"
	"sysward/internal/netmon"
	"sysward/internal/rules"
	"sysward/internal/threat"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/cors"
)

func main() {
	log.Println("SysWard başlatılıyor...")

	// 1. eBPF programını yükle
	objs, links, err := ebpf.LoadAndAttach()
	if err != nil {
		log.Fatal("eBPF yükleme hatası:", err)
	}
	defer objs.Close()
	for _, l := range links {
		defer l.Close()
	}
	log.Println("eBPF tracepoint'leri başarıyla kernel'a bağlandı.")

	// 2. Tehdit istihbaratı listesini yükle
	threats := threat.New()
	log.Printf("Tehdit listesi yüklendi: %d zararlı IP.", threats.Count())

	// 3. Network monitor'ü başlat (ring buffer okuyucusu)
	nm, err := netmon.New(objs.ConnEvents, threats)
	if err != nil {
		log.Fatal("Network monitor başlatılamadı:", err)
	}
	defer nm.Close()
	go nm.Run()
	log.Println("Network monitor aktif (connect olayları dinleniyor).")

	// 4. Rules engine'i başlat (statik kurallar + dinamik baseline)
	cfg, err := rules.Load("./configs/rules.yaml")
	if err != nil {
		log.Printf("UYARI: kural dosyası yüklenemedi, statik kurallar devre dışı: %v", err)
		cfg = nil
	} else {
		log.Printf("Kural dosyası yüklendi: %d profil, %d LOLBin.", len(cfg.Profiles), len(cfg.Lolbins))
	}
	engine := rules.New(cfg)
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
	log.Println("Rules engine aktif (anomali tespiti çalışıyor).")

	// 5. Hardening scanner'ı başlat (SUID/SGID, SSH, açık portlar)
	scanner := hardening.New()
	scanner.Start(5*time.Minute, nil)
	log.Println("Hardening scanner aktif (ilk tarama arka planda çalışıyor).")

	// 6. Aksiyon uçları için kimlik doğrulama token'ı
	token := os.Getenv("SYSWARD_TOKEN")
	if token == "" {
		buf := make([]byte, 16)
		if _, err := rand.Read(buf); err != nil {
			log.Fatal("token üretilemedi:", err)
		}
		token = hex.EncodeToString(buf)
		log.Printf("UYARI: SYSWARD_TOKEN ayarlı değil — oturumluk token üretildi:\n    %s", token)
		log.Printf("Aksiyon örneği: curl -X POST -H 'Authorization: Bearer %s' -d '{\"pid\":N}' http://host:8080/api/kill", token)
	} else {
		log.Println("Aksiyon uçları için ortamdaki SYSWARD_TOKEN kullanılıyor.")
	}

	// 7. HTTP Sunucusunu başlat
	r := chi.NewRouter()
	r.Use(cors.Handler(cors.Options{
		AllowedOrigins: []string{"*"},
		AllowedMethods: []string{"GET", "POST", "OPTIONS"},
		AllowedHeaders: []string{"Content-Type", "Authorization", "X-SysWard-Token"},
	}))

	// Salt-okunur API rotaları (token gerektirmez)
	r.Get("/api/tree", api.TreeHandler(objs))
	r.Get("/api/connections", api.ConnectionsHandler(nm))
	r.Get("/api/alerts", api.AlertsHandler(engine))
	r.Get("/api/hardening", api.HardeningHandler(scanner))

	// Aksiyon (Kısıtla) katmanı — POST, token korumalı
	r.Group(func(pr chi.Router) {
		pr.Use(api.RequireToken(token))
		pr.Post("/api/kill", api.KillHandler())
		pr.Post("/api/suspend", api.SuspendHandler())
	})

	// Frontend statik dosyalarını (Next.js export çıktısı) kökte (/) yayınla.
	// Çıktıyı üretmek için: cd frontend && npm install && npm run build
	fs := http.FileServer(http.Dir("./frontend/out"))
	r.Handle("/*", fs)

	// Dinleme adresi (varsayılan tüm arayüzler; yalnız yerel için
	// SYSWARD_ADDR=127.0.0.1:8080 verilebilir).
	addr := os.Getenv("SYSWARD_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	log.Printf("API ve Arayüz %s adresinde yayında.", addr)
	if err := http.ListenAndServe(addr, r); err != nil {
		log.Fatal(err)
	}
}
