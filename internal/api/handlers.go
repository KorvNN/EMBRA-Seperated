// internal/api/handlers.go
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"

	"embra/internal/bus"
	"embra/internal/collector"
	"embra/internal/ebpf"
	"embra/internal/hardening"
	"embra/internal/netmon"
	"embra/internal/novelty"
	"embra/internal/respond"
	"embra/internal/rules"
	"embra/internal/store"
	"embra/internal/sysinfo"
	"embra/internal/threat"

	"golang.org/x/sys/unix"
)

type statsSource interface {
	Stats() (readErrs, decodeErrs uint64)
}

type fingerprintStatsSource interface {
	FingerprintStats() (total, verified, mismatch, unverifiable, unknown, evictions uint64)
}

type fingerprintSummary struct {
	Total        uint64 `json:"total"`
	Verified     uint64 `json:"verified"`
	Mismatch     uint64 `json:"mismatch"`
	Unverifiable uint64 `json:"unverifiable"`
	Unknown      uint64 `json:"unknown"`
	Evictions    uint64 `json:"evictions"`
}

type noveltyHealthSource interface {
	Health() novelty.Health
}

type probeSummary struct {
	Attached int                `json:"attached"`
	Total    int                `json:"total"`
	Failed   []ebpf.ProbeStatus `json:"failed"`
}

// healthStatus, telemetri bütünlüğü sinyallerinden sağlık kararını saf biçimde üretir.
func healthStatus(probes []ebpf.ProbeStatus, dropped, readErrs, decodeErrs, ringbufDrops uint64) string {
	if dropped > 0 || readErrs > 0 || decodeErrs > 0 || ringbufDrops > 0 {
		return "degraded"
	}
	for _, probe := range probes {
		if probe.Required && !probe.Attached {
			return "degraded"
		}
	}
	return "ok"
}

func summarizeProbes(probes []ebpf.ProbeStatus) probeSummary {
	summary := probeSummary{Total: len(probes), Failed: []ebpf.ProbeStatus{}}
	for _, probe := range probes {
		if probe.Attached {
			summary.Attached++
		} else {
			summary.Failed = append(summary.Failed, probe)
		}
	}
	return summary
}

// HealthHandler, probe attach sonuçları ile userspace teslimat/okuma/çözümleme
// kayıplarını görünür kılar.
func HealthHandler(b *bus.Bus, probes []ebpf.ProbeStatus, ringbufDrops func() uint64, noveltyStore noveltyHealthSource, monitors ...statsSource) http.HandlerFunc {
	type response struct {
		Status            string             `json:"status"`
		DroppedDeliveries uint64             `json:"dropped_deliveries"`
		Probes            probeSummary       `json:"probes"`
		ReadErrors        uint64             `json:"read_errors"`
		DecodeErrors      uint64             `json:"decode_errors"`
		RingbufDrops      uint64             `json:"ringbuf_drops"`
		Fingerprint       fingerprintSummary `json:"fingerprint"`
		NoveltyStore      string             `json:"novelty_store"`
		Novelty           novelty.Health     `json:"novelty"`
	}
	return func(w http.ResponseWriter, _ *http.Request) {
		dropped := b.Dropped()
		var kernelDrops uint64
		if ringbufDrops != nil {
			kernelDrops = ringbufDrops()
		}
		var readErrs, decodeErrs uint64
		var fingerprint fingerprintSummary
		noveltyHealth := novelty.Health{Status: "disabled"}
		if noveltyStore != nil {
			noveltyHealth = noveltyStore.Health()
		}
		for _, monitor := range monitors {
			reads, decodes := monitor.Stats()
			readErrs += reads
			decodeErrs += decodes
			if source, ok := monitor.(fingerprintStatsSource); ok {
				total, verified, mismatch, unverifiable, unknown, evictions := source.FingerprintStats()
				fingerprint.Total += total
				fingerprint.Verified += verified
				fingerprint.Mismatch += mismatch
				fingerprint.Unverifiable += unverifiable
				fingerprint.Unknown += unknown
				fingerprint.Evictions += evictions
			}
		}
		w.Header().Set("Content-Type", "application/json")
		status := healthStatus(probes, dropped, readErrs, decodeErrs, kernelDrops)
		if noveltyHealth.Status == "error" || noveltyHealth.Status == "corrupt" {
			status = "degraded"
		}
		json.NewEncoder(w).Encode(response{
			Status:            status,
			DroppedDeliveries: dropped, Probes: summarizeProbes(probes),
			ReadErrors: readErrs, DecodeErrors: decodeErrs, RingbufDrops: kernelDrops,
			Fingerprint: fingerprint, NoveltyStore: noveltyHealth.Status, Novelty: noveltyHealth,
		})
	}
}

func NoveltyHandler(store *novelty.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(store.View())
	}
}

type noveltyApproveRequest struct {
	Fingerprint string `json:"fp"`
	Class       string `json:"class"`
	Qualifier   string `json:"qualifier"`
}

func NoveltyApproveHandler(store *novelty.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req noveltyApproveRequest
		dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&req); err != nil {
			writeAction(w, http.StatusBadRequest, actionResponse{
				Action: "novelty_approve", Message: "geçersiz istek: gövde {\"fp\":\"...\",\"class\":\"...\",\"qualifier\":\"...\"} olmalı",
			})
			return
		}
		health := store.Health()
		if health.Status == "error" || health.Status == "corrupt" {
			writeAction(w, http.StatusConflict, actionResponse{
				Action: "novelty_approve", Message: "novelty store hata durumunda; önce reset gerekli",
			})
			return
		}
		key := novelty.Key{
			Fingerprint: strings.TrimSpace(req.Fingerprint),
			Class:       strings.TrimSpace(req.Class),
			Qualifier:   strings.TrimSpace(req.Qualifier),
		}
		if !store.Approve(key) {
			writeAction(w, http.StatusBadRequest, actionResponse{
				Action: "novelty_approve", Message: "fp, class ve qualifier boş olamaz",
			})
			return
		}
		if err := store.Flush(r.Context()); err != nil {
			writeAction(w, http.StatusInternalServerError, actionResponse{
				Action: "novelty_approve", Message: "onay kalıcılaştırılamadı: " + err.Error(),
			})
			return
		}
		writeAction(w, http.StatusOK, actionResponse{
			Success: true, Action: "novelty_approve", Message: "davranış normal olarak onaylandı",
		})
	}
}

func NoveltyResetHandler(store *novelty.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := store.Reset(r.Context()); err != nil {
			writeAction(w, http.StatusInternalServerError, actionResponse{
				Action: "novelty_reset", Message: "novelty store sıfırlanamadı: " + err.Error(),
			})
			return
		}
		writeAction(w, http.StatusOK, actionResponse{
			Success: true, Action: "novelty_reset", Message: "novelty kayıtları silindi",
		})
	}
}

func TreeHandler(objs *ebpf.SyscallCounterObjects) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		tree := collector.GetTree(objs)
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(tree)
	}
}

// ConnectionsHandler, netmon'un aktif bağlantı tablosunu (tehdit durumu
// dahil) JSON olarak sunar.
func ConnectionsHandler(nm *netmon.Monitor) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		conns := nm.Snapshot()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(conns)
	}
}

// ThreatHandler, threat-intel feed'inin anlık durumunu sunar (toplam IP,
// feed sayısı, son indirme zamanı, varsa son hata). Updater nil olabilir
// (feed kapalı) — o durumda yalnız toplam sayı döner.
func ThreatHandler(db *threat.DB, feed *threat.Updater) http.HandlerFunc {
	type resp struct {
		Total int                `json:"total"`
		Feed  *threat.FeedStatus `json:"feed,omitempty"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		out := resp{Total: db.Count()}
		if feed != nil {
			s := feed.Status()
			out.Feed = &s
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(out)
	}
}

// ThreatLookupHandler, tek bir IP ya da alan adının tehdit durumunu sorgular
// (?ip=...). Lookup lokaldir; hiçbir şey dış servise gitmez.
func ThreatLookupHandler(db *threat.DB) http.HandlerFunc {
	type resp struct {
		IP     string `json:"ip"`
		Status string `json:"status"`
		Note   string `json:"note,omitempty"`
	}
	return func(w http.ResponseWriter, r *http.Request) {
		q := strings.TrimSpace(r.URL.Query().Get("ip"))
		w.Header().Set("Content-Type", "application/json")
		if q == "" {
			w.WriteHeader(http.StatusBadRequest)
			json.NewEncoder(w).Encode(resp{Status: "error", Note: "?ip= parametresi gerekli"})
			return
		}
		if net.ParseIP(q) != nil {
			json.NewEncoder(w).Encode(resp{IP: q, Status: db.Lookup(q), Note: db.Note(q)})
			return
		}
		status, note := db.LookupDomain(q)
		json.NewEncoder(w).Encode(resp{IP: q, Status: status, Note: note})
	}
}

// AlertsHandler, rules engine'in en son ürettiği anomali alarmlarını JSON
// olarak sunar.
func AlertsHandler(eng *rules.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		alerts := eng.Alerts()
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(alerts)
	}
}

// BaselineHandler, dinamik baseline'ın anlık görüntüsünü sunar: öğrenme
// durumu (kalan süre), öğrenilen process→syscall profilleri ve onaylar.
func BaselineHandler(eng *rules.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(eng.BaselineSnapshot())
	}
}

type baselineApproveRequest struct {
	Process  string   `json:"process"`
	Syscalls []string `json:"syscalls"`
}

// BaselineApproveHandler, kullanıcının "bu benim normalim" dediği
// syscall'ları sürecin baseline profiline işler (POST, token korumalı —
// tespit davranışını değiştirdiği için kill/suspend ile aynı seviyede
// korunur).
func BaselineApproveHandler(eng *rules.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req baselineApproveRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeAction(w, http.StatusBadRequest, actionResponse{
				Action: "baseline_approve", Message: "geçersiz istek: gövde {\"process\":\"ad\",\"syscalls\":[...]} olmalı",
			})
			return
		}
		if err := eng.Approve(req.Process, req.Syscalls); err != nil {
			writeAction(w, http.StatusBadRequest, actionResponse{
				Action: "baseline_approve", Message: err.Error(),
			})
			return
		}
		writeAction(w, http.StatusOK, actionResponse{
			Success: true, Action: "baseline_approve",
			Message: fmt.Sprintf("'%s' profiline %d syscall eklendi", req.Process, len(req.Syscalls)),
		})
	}
}

// BaselineUnapproveHandler, daha önce onaylanmış syscall'ları geri çeker
// (POST {"process":"ad","syscalls":[...]}). Onay verme ile aynı korumada —
// tespit davranışını değiştirir.
func BaselineUnapproveHandler(eng *rules.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req baselineApproveRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeAction(w, http.StatusBadRequest, actionResponse{
				Action: "baseline_unapprove", Message: "geçersiz istek: gövde {\"process\":\"ad\",\"syscalls\":[...]} olmalı",
			})
			return
		}
		if err := eng.Unapprove(req.Process, req.Syscalls); err != nil {
			writeAction(w, http.StatusBadRequest, actionResponse{
				Action: "baseline_unapprove", Message: err.Error(),
			})
			return
		}
		writeAction(w, http.StatusOK, actionResponse{
			Success: true, Action: "baseline_unapprove",
			Message: fmt.Sprintf("'%s' profilinden %d onay kaldırıldı", req.Process, len(req.Syscalls)),
		})
	}
}

// BaselineResetHandler, öğrenilmiş profilleri silip öğrenmeyi yeniden
// başlatır (POST, token korumalı — geri alınamaz, tespit davranışını
// değiştirir). Kullanıcı onayları korunur.
func BaselineResetHandler(eng *rules.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if err := eng.ResetBaseline(); err != nil {
			writeAction(w, http.StatusInternalServerError, actionResponse{
				Action: "baseline_reset", Message: err.Error(),
			})
			return
		}
		writeAction(w, http.StatusOK, actionResponse{
			Success: true, Action: "baseline_reset",
			Message: "profiller silindi, öğrenme yeniden başladı",
		})
	}
}

// BaselineExportHandler, mevcut profil durumunu indirilebilir baseline.json
// olarak sunar (yedekleme / başka makineye taşıma).
func BaselineExportHandler(eng *rules.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		data, err := eng.ExportJSON()
		if err != nil {
			http.Error(w, `{"error":"baseline dışa aktarılamadı"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Content-Disposition", `attachment; filename="baseline.json"`)
		w.Write(data)
	}
}

// BaselineImportHandler, dışa aktarılmış bir baseline.json'ı yükler
// (POST, token korumalı). ?mode=replace → mevcut profiller değiştirilir;
// ?mode=add → yalnız olmayan profiller eklenir, var olanlara dokunulmaz.
func BaselineImportHandler(eng *rules.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		mode := r.URL.Query().Get("mode")
		if mode == "" {
			mode = "replace"
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 8<<20)) // 8 MB üst sınır
		if err != nil {
			writeAction(w, http.StatusBadRequest, actionResponse{
				Action: "baseline_import", Message: "gövde okunamadı: " + err.Error(),
			})
			return
		}
		n, err := eng.Import(body, mode)
		if err != nil {
			writeAction(w, http.StatusBadRequest, actionResponse{
				Action: "baseline_import", Message: err.Error(),
			})
			return
		}
		writeAction(w, http.StatusOK, actionResponse{
			Success: true, Action: "baseline_import",
			Message: fmt.Sprintf("%d süreç profili yüklendi (%s modu)", n, mode),
		})
	}
}

type baselineEnableRequest struct {
	Enabled bool `json:"enabled"`
}

// BaselineEnableHandler, davranış profili motorunu açar/kapar (POST,
// token korumalı). Kapalıyken öğrenme ve sapma tespiti durur; Sigma ve
// statik kurallar etkilenmez.
func BaselineEnableHandler(eng *rules.Engine) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req baselineEnableRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeAction(w, http.StatusBadRequest, actionResponse{
				Action: "baseline_enable", Message: "geçersiz istek: gövde {\"enabled\":true|false} olmalı",
			})
			return
		}
		if err := eng.SetBaselineEnabled(req.Enabled); err != nil {
			writeAction(w, http.StatusInternalServerError, actionResponse{
				Action: "baseline_enable", Message: err.Error(),
			})
			return
		}
		msg := "davranış profili motoru kapatıldı"
		if req.Enabled {
			msg = "davranış profili motoru açıldı"
		}
		writeAction(w, http.StatusOK, actionResponse{Success: true, Action: "baseline_enable", Message: msg})
	}
}

// HardeningHandler, hardening scanner'ın en son raporunu sunar.
// ?refresh=1 ile taramayı senkron olarak yeniden tetikler (yavaş olabilir).
func HardeningHandler(sc *hardening.Scanner) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var rep hardening.Report
		if r.URL.Query().Get("refresh") == "1" {
			rep = sc.RefreshIfStale(30 * time.Second)
		} else {
			rep = sc.Report()
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(rep)
	}
}

// EventsHandler, event timeline'ını sorgular.
//
//	GET /api/events?since=RFC3339&until=RFC3339&pid=N&source=S&type=T&severity=X&limit=N
func EventsHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		var f store.Filter
		if v := q.Get("since"); v != "" {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				f.Since = t
			}
		}
		if v := q.Get("until"); v != "" {
			if t, err := time.Parse(time.RFC3339, v); err == nil {
				f.Until = t
			}
		}
		if v := q.Get("pid"); v != "" {
			if n, err := strconv.ParseUint(v, 10, 32); err == nil {
				f.PID = uint32(n)
			}
		}
		if v := q.Get("limit"); v != "" {
			if n, err := strconv.Atoi(v); err == nil {
				f.Limit = n
			}
		}
		f.Source = q.Get("source")
		f.Type = q.Get("type")
		f.Severity = q.Get("severity")

		events, err := st.Query(f)
		if err != nil {
			http.Error(w, `{"error":"event sorgusu başarısız"}`, http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(events)
	}
}

// ClearAlertsHandler, geçmiş anomalileri (alarm + yüksek/kritik event'ler)
// timeline'dan siler. Kalıcı veri sildiği için token korumalıdır.
func ClearAlertsHandler(st store.Store) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		n, err := st.ClearAlerts()
		if err != nil {
			writeAction(w, http.StatusInternalServerError, actionResponse{
				Action: "clear_alerts", Message: "anomaliler silinemedi: " + err.Error(),
			})
			return
		}
		writeAction(w, http.StatusOK, actionResponse{
			Success: true, Action: "clear_alerts",
			Message: fmt.Sprintf("%d anomali kaydı silindi", n),
		})
	}
}

// SystemHandler, makinenin anlık CPU/RAM kullanımını ve statik donanım/OS
// künyesini sunar. Dashboard'daki canlı kaynak panelini besler.
func SystemHandler() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(sysinfo.Collect())
	}
}

// ---------- Oto-tepki (auto-suspend) durum + aç/kapa ----------

type respondStatus struct {
	Enabled bool `json:"enabled"`
}

// RespondStatusHandler, oto-tepkinin (auto-suspend) açık olup olmadığını
// döndürür (salt okunur — Ayarlar toggle'ı bunu okur).
func RespondStatusHandler(rsp *respond.Responder) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(respondStatus{Enabled: rsp.Enabled()})
	}
}

type respondEnableRequest struct {
	Enabled bool `json:"enabled"`
}

// RespondEnableHandler, oto-tepkiyi çalışma anında açar/kapatır
// (POST {"enabled":true|false}). Süreç dondurma davranışını değiştirdiği için
// kill/suspend ile aynı token korumasındadır.
func RespondEnableHandler(rsp *respond.Responder) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req respondEnableRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeAction(w, http.StatusBadRequest, actionResponse{
				Action: "respond_enable", Message: "geçersiz istek: gövde {\"enabled\":true|false} olmalı",
			})
			return
		}
		rsp.SetEnabled(req.Enabled)
		msg := "oto-tepki kapatıldı"
		if req.Enabled {
			msg = "oto-tepki açıldı — yüksek-güven sinyalde süreç dondurulur (SIGSTOP)"
		}
		writeAction(w, http.StatusOK, actionResponse{Success: true, Action: "respond_enable", Message: msg})
	}
}

// ---------- Aksiyon (Kısıtla) katmanı: kill / suspend ----------

type actionRequest struct {
	PID int `json:"pid"`
}

type actionResponse struct {
	Success bool   `json:"success"`
	PID     int    `json:"pid"`
	Action  string `json:"action"`
	Message string `json:"message"`
}

// protectedNames, isim bazlı kill/suspend'e karşı korunan kritik süreçler.
// İhtiyaca göre genişletilebilir.
var protectedNames = map[string]struct{}{
	"systemd": {}, "init": {}, "kthreadd": {},
	"systemd-journald": {}, "systemd-logind": {}, "systemd-udevd": {},
	"systemd-resolve": {}, "systemd-resolved": {}, "dbus-daemon": {},
	"sshd": {}, "NetworkManager": {}, "polkitd": {},
}

// RequireToken, aksiyon uçlarını (kill/suspend) korur. İstek
//
//	Authorization: Bearer <token>   veya   X-EMBRA-Token: <token>
//
// başlığı taşımıyorsa 401 döner. Karşılaştırma sabit zamanlıdır.
func RequireToken(token string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
			if got == "" {
				got = r.Header.Get("X-EMBRA-Token")
			}
			if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
				writeAction(w, http.StatusUnauthorized, actionResponse{
					Action:  "auth",
					Message: "geçersiz veya eksik token (Authorization: Bearer <token>)",
				})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// KillHandler, bir PID'e SIGKILL gönderir (POST {"pid": N}).
func KillHandler() http.HandlerFunc { return processAction("kill", syscall.SIGKILL) }

// SuspendHandler, bir PID'e SIGSTOP gönderir (POST {"pid": N}).
func SuspendHandler() http.HandlerFunc { return processAction("suspend", syscall.SIGSTOP) }

// ResumeHandler, dondurulmuş bir PID'i SIGCONT ile sürdürür (POST {"pid": N}).
// Oto-tepki (auto-suspend) yanlış pozitifse süreç buradan geri döndürülür.
func ResumeHandler() http.HandlerFunc { return processAction("resume", syscall.SIGCONT) }

func processAction(action string, sig syscall.Signal) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		var req actionRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.PID == 0 {
			writeAction(w, http.StatusBadRequest, actionResponse{
				PID: req.PID, Action: action, Message: "geçersiz istek: gövde {\"pid\": N} olmalı",
			})
			return
		}
		if err := ValidatePID(req.PID); err != nil {
			writeAction(w, http.StatusForbidden, actionResponse{
				PID: req.PID, Action: action, Message: err.Error(),
			})
			return
		}
		if err := SignalPID(req.PID, sig); err != nil {
			writeAction(w, http.StatusInternalServerError, actionResponse{
				PID: req.PID, Action: action, Message: "sinyal gönderilemedi: " + err.Error(),
			})
			return
		}
		writeAction(w, http.StatusOK, actionResponse{
			Success: true, PID: req.PID, Action: action,
			Message: fmt.Sprintf("PID %d için '%s' uygulandı", req.PID, action),
		})
	}
}

// SignalPID, hedef süreci pidfd ile sabitleyip yeniden doğruladıktan sonra
// sinyal yollar. Böylece ValidatePID ile kill arasındaki PID yeniden-kullanım
// penceresi kapanır. pidfd desteklemeyen eski kernel'de mevcut doğrula+kill
// davranışına kontrollü olarak geri düşer.
func SignalPID(pid int, sig syscall.Signal) error {
	fd, err := unix.PidfdOpen(pid, 0)
	if err != nil {
		if errors.Is(err, unix.ENOSYS) {
			if err := ValidatePID(pid); err != nil {
				return err
			}
			return syscall.Kill(pid, sig)
		}
		return fmt.Errorf("pidfd açılamadı: %w", err)
	}
	defer unix.Close(fd)

	// pidfd süreci sabitledikten sonra koruma politikasını aynı hedef üzerinde
	// yeniden uygula; aradaki exit/reuse artık başka sürece sinyal gönderemez.
	if err := ValidatePID(pid); err != nil {
		return err
	}
	if err := unix.PidfdSendSignal(fd, unix.Signal(sig), nil, 0); err != nil {
		if errors.Is(err, unix.ENOSYS) {
			return syscall.Kill(pid, sig)
		}
		return err
	}
	return nil
}

// ValidatePID, bir aksiyonun güvenli olup olmadığını denetler. Korunanlar:
// init/PID<=1, EMBRA'ın kendisi, kernel thread'ler (PID 2 ve çocukları) ve
// isim bazlı kritik sistem süreçleri (systemd vb.). Oto-tepki (respond) de
// dondurmadan önce bunu çağırır.
func ValidatePID(pid int) error {
	switch {
	case pid <= 1:
		return fmt.Errorf("PID %d korumalı (init/kernel, asla durdurulamaz)", pid)
	case pid == os.Getpid():
		return fmt.Errorf("EMBRA kendi sürecini (PID %d) hedef alamaz", pid)
	}
	if _, err := os.Stat(fmt.Sprintf("/proc/%d", pid)); err != nil {
		return fmt.Errorf("PID %d bulunamadı (süreç mevcut değil)", pid)
	}
	name, ppid := procNamePPID(pid)
	if pid == 2 || ppid == 2 {
		return fmt.Errorf("PID %d bir kernel thread, korumalı", pid)
	}
	if _, prot := protectedNames[name]; prot {
		return fmt.Errorf("PID %d korumalı sistem süreci (%s)", pid, name)
	}
	return nil
}

// procNamePPID, /proc/<pid>/status'tan süreç adını ve PPID'sini okur.
func procNamePPID(pid int) (name string, ppid int) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return "", 0
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "Name:\t") {
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:\t"))
		} else if strings.HasPrefix(line, "PPid:\t") {
			ppid, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(line, "PPid:\t")))
		}
	}
	return name, ppid
}

func writeAction(w http.ResponseWriter, code int, resp actionResponse) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(resp)
}
