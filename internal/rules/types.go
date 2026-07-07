// internal/rules/types.go
//
// Rules engine veri tipleri: YAML şeması (Config/Profile/Lolbin) ve
// üretilen anomali çıktısı (Alert) ile motorun beklediği girdi
// (ProcessProfile).
package rules

// Config, configs/rules.yaml dosyasının tamamını temsil eder.
type Config struct {
	Learning   Learning           `yaml:"learning"`
	Noise      Noise              `yaml:"noise"`
	ThreatFeed ThreatFeed         `yaml:"threat_feed"`
	Profiles   map[string]Profile `yaml:"profiles"`
	Lolbins    []Lolbin           `yaml:"lolbins"`
}

// ThreatFeed, threat-intel feed güncelleyicisinin (internal/threat) ayarı.
// IntervalHours: 0/eksik = varsayılan (6 saat), negatif = feed kapalı.
// URL boşsa varsayılan feed (abuse.ch Feodo Tracker) kullanılır.
type ThreatFeed struct {
	IntervalHours int    `yaml:"interval_hours"`
	URL           string `yaml:"url"`
}

// Noise, tekrarlayan telemetri bastırıcısının (internal/noise) ayarı.
// WindowSeconds: 0/eksik = varsayılan kullanılır, negatif = filtre kapalı.
type Noise struct {
	WindowSeconds int `yaml:"window_seconds"`
}

// Learning, dinamik baseline öğrenme parametreleri.
type Learning struct {
	MinUptimeMinutes     int      `yaml:"min_uptime_minutes"`
	RejectIfLolbinActive bool     `yaml:"reject_if_lolbin_active"`
	MinDeviationSyscalls int      `yaml:"min_deviation_syscalls"`
	IgnoreProcesses      []string `yaml:"ignore_processes"`
}

// Profile, bilinen bir process için beklenen/yasak syscall kümeleri.
type Profile struct {
	Expected  []string `yaml:"expected"`
	Forbidden []string `yaml:"forbidden"`
	Severity  string   `yaml:"severity"`
}

// Lolbin, kötüye kullanılabilen bir binary ve şüpheli syscall kombinasyonları.
type Lolbin struct {
	Name         string        `yaml:"name"`
	Combinations []Combination `yaml:"combinations"`
}

// Combination, hepsi birlikte görüldüğünde alarm üreten syscall kümesi.
type Combination struct {
	Syscalls    []string `yaml:"syscalls"`
	Description string   `yaml:"description"`
	Severity    string   `yaml:"severity"`
}

// Alert, üretilen tek bir anomali kaydı (frontend Anomali Paneli'ne sunulur).
type Alert struct {
	PID      uint32   `json:"pid"`
	Process  string   `json:"process"`
	User     string   `json:"user"`
	Reason   string   `json:"reason"`
	Severity string   `json:"severity"`
	Source   string   `json:"source"`   // "profile", "lolbin", "baseline"
	Syscalls []string `json:"syscalls"` // alarmı tetikleyen syscall'lar
}

// Alert kaynakları.
const (
	SourceProfile  = "profile"
	SourceLolbin   = "lolbin"
	SourceBaseline = "baseline"
)

// ProcessProfile, motorun değerlendirdiği tek bir sürecin çalışma anı
// görüntüsüdür. Syscalls bir küme gibi kullanılır (değerler sayımdır).
type ProcessProfile struct {
	PID      uint32
	Name     string
	User     string
	Syscalls map[string]uint64
}
