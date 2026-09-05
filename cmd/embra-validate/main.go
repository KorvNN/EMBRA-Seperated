// Command embra-validate performs safe collector contract checks against a
// running EMBRA instance. Each probe reports the syscall's actual return value
// as ground truth; the parent then reconciles it with EMBRA's raw event.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/unix"
)

const probeCommand = "__embra_probe"

type groundTruth struct {
	Scenario  string    `json:"scenario"`
	PID       int       `json:"pid"`
	Time      time.Time `json:"time"`
	EventType string    `json:"event_type"`
	Qualifier string    `json:"qualifier"`
	Operation string    `json:"operation,omitempty"`
	Outcome   string    `json:"outcome"`
	Errno     int       `json:"errno"`
}

type embraEvent struct {
	Time   time.Time         `json:"time"`
	Type   string            `json:"type"`
	PID    uint32            `json:"pid"`
	Binary string            `json:"binary"`
	Fields map[string]string `json:"fields"`
}

type validationResult struct {
	GroundTruth groundTruth `json:"ground_truth"`
	Passed      bool        `json:"passed"`
	Skipped     bool        `json:"skipped,omitempty"`
	Reason      string      `json:"reason,omitempty"`
	Event       *embraEvent `json:"event,omitempty"`
}

type report struct {
	Version   int                `json:"version"`
	Generated time.Time          `json:"generated_at"`
	API       string             `json:"api"`
	Health    json.RawMessage    `json:"health"`
	Kernel    string             `json:"kernel,omitempty"`
	Distro    string             `json:"distro,omitempty"`
	Total     int                `json:"total"`
	Passed    int                `json:"passed"`
	Failed    int                `json:"failed"`
	Skipped   int                `json:"skipped"`
	Results   []validationResult `json:"results"`
}

type probeStatus struct {
	Name     string `json:"name"`
	Attached bool   `json:"attached"`
	Err      string `json:"err,omitempty"`
}

type healthSnapshot struct {
	Probes struct {
		Manifest []probeStatus `json:"manifest"`
	} `json:"probes"`
}

type scenarioDefinition struct {
	Name           string
	RequiredProbes []string
}

var scenarios = []scenarioDefinition{
	{Name: "file_open_shadow"},
	{Name: "ptrace_attach"},
	{Name: "setuid_current"},
	{Name: "setgid_current"},
	{Name: "namespace_newuser"},
	{Name: "rawsock_icmp"},
	{Name: "memfd_create"},
	{Name: "mount_tmpfs"},
	{Name: "unlink_watched_path"},
	{Name: "kmod_init_invalid", RequiredProbes: []string{"sys_enter_init_module", "sys_exit_init_module"}},
	{Name: "bpf_prog_load_invalid", RequiredProbes: []string{"sys_enter_bpf", "sys_exit_bpf"}},
}

func main() {
	if len(os.Args) == 3 && os.Args[1] == probeCommand {
		if err := runProbe(os.Args[2], os.Stdout); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		return
	}

	apiBase := flag.String("api", "http://127.0.0.1:8080", "EMBRA API base URL")
	timeout := flag.Duration("timeout", 5*time.Second, "event başına bekleme süresi")
	output := flag.String("output", "", "opsiyonel JSON rapor yolu")
	flag.Parse()

	if err := validateAPIBase(*apiBase); err != nil {
		fmt.Fprintln(os.Stderr, "api:", err)
		os.Exit(2)
	}

	r := report{Version: 1, Generated: time.Now(), API: strings.TrimRight(*apiBase, "/")}
	r.Kernel = kernelRelease()
	r.Distro = distroName()
	client := &http.Client{Timeout: 2 * time.Second}
	health, err := fetchHealth(client, r.API)
	if err != nil {
		fmt.Fprintln(os.Stderr, "EMBRA health:", err)
		os.Exit(2)
	}
	r.Health = health

	for _, scenario := range scenarios {
		if reason := unavailableReason(health, scenario); reason != "" {
			result := validationResult{
				GroundTruth: groundTruth{Scenario: scenario.Name},
				Skipped:     true,
				Reason:      reason,
			}
			r.Results = append(r.Results, result)
			r.Skipped++
			fmt.Printf("- %-22s %s\n", scenario.Name, result.Reason)
			continue
		}
		result := executeScenario(client, r.API, *timeout, scenario.Name)
		r.Results = append(r.Results, result)
		if result.Passed {
			r.Passed++
			fmt.Printf("✓ %-22s %s/%s outcome=%s\n", scenario.Name, result.GroundTruth.EventType,
				result.GroundTruth.Qualifier, result.GroundTruth.Outcome)
		} else {
			r.Failed++
			fmt.Printf("✗ %-22s %s\n", scenario.Name, result.Reason)
		}
	}
	r.Total = len(r.Results)

	encoded, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, "rapor:", err)
		os.Exit(2)
	}
	if *output != "" {
		if err := os.MkdirAll(filepath.Dir(*output), 0o750); err != nil {
			fmt.Fprintln(os.Stderr, "rapor dizini:", err)
			os.Exit(2)
		}
		if err := os.WriteFile(*output, append(encoded, '\n'), 0o600); err != nil {
			fmt.Fprintln(os.Stderr, "rapor yazma:", err)
			os.Exit(2)
		}
		fmt.Println("rapor:", *output)
	}
	if r.Failed > 0 {
		os.Exit(1)
	}
}

func fetchHealth(client *http.Client, apiBase string) (json.RawMessage, error) {
	resp, err := client.Get(apiBase + "/api/health")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	if !json.Valid(body) {
		return nil, errors.New("geçersiz JSON")
	}
	return json.RawMessage(body), nil
}

// unavailableReason yalnız probe desteği çekirdeğe göre opsiyonel olan
// senaryoları atlar. Manifest yoksa testi başarılı varsaymaz; kanıtın neden
// üretilemediğini rapora açıkça yazar.
func unavailableReason(raw json.RawMessage, scenario scenarioDefinition) string {
	if len(scenario.RequiredProbes) == 0 {
		return ""
	}
	var health healthSnapshot
	if err := json.Unmarshal(raw, &health); err != nil {
		return "probe manifesti çözülemedi: " + err.Error()
	}
	if len(health.Probes.Manifest) == 0 {
		return "health probe manifesti sunmuyor"
	}
	byName := make(map[string]probeStatus, len(health.Probes.Manifest))
	for _, probe := range health.Probes.Manifest {
		byName[probe.Name] = probe
	}
	for _, name := range scenario.RequiredProbes {
		probe, ok := byName[name]
		if !ok {
			return "probe manifestinde yok: " + name
		}
		if !probe.Attached {
			reason := "probe bağlı değil: " + name
			if probe.Err != "" {
				reason += " (" + probe.Err + ")"
			}
			return reason
		}
	}
	return ""
}

func executeScenario(client *http.Client, apiBase string, timeout time.Duration, name string) validationResult {
	cmd := exec.Command(os.Args[0], probeCommand, name)
	stdout, err := cmd.Output()
	if err != nil {
		return validationResult{GroundTruth: groundTruth{Scenario: name}, Reason: "probe çalışmadı: " + err.Error()}
	}
	var truth groundTruth
	if err := json.Unmarshal(stdout, &truth); err != nil {
		return validationResult{GroundTruth: groundTruth{Scenario: name}, Reason: "ground truth çözülemedi: " + err.Error()}
	}

	deadline := time.Now().Add(timeout)
	var last []embraEvent
	for {
		events, err := fetchEvents(client, apiBase, truth)
		if err != nil {
			return validationResult{GroundTruth: truth, Reason: "EMBRA event sorgusu: " + err.Error()}
		}
		last = events
		for i := range events {
			if ok, reason := eventMatches(truth, &events[i]); ok {
				return validationResult{GroundTruth: truth, Passed: true, Event: &events[i]}
			} else if time.Now().After(deadline) {
				return validationResult{GroundTruth: truth, Reason: reason, Event: &events[i]}
			}
		}
		if time.Now().After(deadline) {
			reason := "ham event görülmedi"
			if len(last) > 0 {
				reason = "uygun class/qualifier/outcome görülmedi"
			}
			return validationResult{GroundTruth: truth, Reason: reason}
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func fetchEvents(client *http.Client, apiBase string, truth groundTruth) ([]embraEvent, error) {
	endpoint, err := url.Parse(apiBase + "/api/events")
	if err != nil {
		return nil, err
	}
	q := endpoint.Query()
	q.Set("pid", strconv.Itoa(truth.PID))
	q.Set("type", truth.EventType)
	q.Set("since", truth.Time.Add(-time.Second).UTC().Format(time.RFC3339Nano))
	q.Set("limit", "20")
	endpoint.RawQuery = q.Encode()
	resp, err := client.Get(endpoint.String())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var events []embraEvent
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&events); err != nil {
		return nil, err
	}
	return events, nil
}

func eventMatches(truth groundTruth, ev *embraEvent) (bool, string) {
	if ev == nil {
		return false, "event nil"
	}
	if ev.Type != truth.EventType || int(ev.PID) != truth.PID {
		return false, fmt.Sprintf("event kimliği farklı: type=%s pid=%d", ev.Type, ev.PID)
	}
	if got := ev.Fields["severity_qualifier"]; got != truth.Qualifier {
		return false, fmt.Sprintf("qualifier=%q, beklenen %q", got, truth.Qualifier)
	}
	if got := ev.Fields["outcome"]; got != truth.Outcome {
		return false, fmt.Sprintf("outcome=%q, ground truth %q", got, truth.Outcome)
	}
	if truth.Operation != "" && ev.Fields["op"] != truth.Operation {
		return false, fmt.Sprintf("op=%q, beklenen %q", ev.Fields["op"], truth.Operation)
	}
	if truth.Errno != 0 && ev.Fields["errno"] != strconv.Itoa(truth.Errno) {
		return false, fmt.Sprintf("errno=%q, ground truth %d", ev.Fields["errno"], truth.Errno)
	}
	if strings.TrimSpace(ev.Fields["fp"]) == "" || ev.Fields["fp"] == "unknown" {
		return false, "event geçerli executable fingerprint taşımıyor"
	}
	if ev.Fields["fp_verification"] != "verified" {
		return false, "fp_verification=" + ev.Fields["fp_verification"] + ", beklenen verified"
	}
	return true, ""
}

func runProbe(name string, out io.Writer) error {
	truth := groundTruth{Scenario: name, PID: os.Getpid(), Time: time.Now()}
	var err error
	switch name {
	case "file_open_shadow":
		truth.EventType, truth.Qualifier = "file_open", "/etc/shadow"
		var fd int
		fd, err = unix.Open("/etc/shadow", unix.O_RDONLY|unix.O_CLOEXEC, 0)
		if err == nil {
			_ = unix.Close(fd)
		}
	case "ptrace_attach":
		truth.EventType, truth.Qualifier = "ptrace", "attach"
		sleepPath, lookErr := exec.LookPath("sleep")
		if lookErr != nil {
			return lookErr
		}
		target := exec.Command(sleepPath, "2")
		if startErr := target.Start(); startErr != nil {
			return startErr
		}
		err = unix.PtraceAttach(target.Process.Pid)
		if err == nil {
			var status unix.WaitStatus
			_, _ = unix.Wait4(target.Process.Pid, &status, 0, nil)
			_ = unix.PtraceDetach(target.Process.Pid)
		}
		_ = target.Process.Kill()
		_ = target.Wait()
	case "setuid_current":
		truth.EventType = "setid"
		truth.Qualifier = "other"
		if os.Geteuid() == 0 {
			truth.Qualifier = "reassert"
		}
		err = unix.Setuid(os.Geteuid())
	case "setgid_current":
		truth.EventType = "setgid"
		truth.Qualifier = "other"
		if os.Getegid() == 0 {
			truth.Qualifier = "to_root"
			if os.Geteuid() == 0 {
				truth.Qualifier = "reassert"
			}
		}
		err = unix.Setgid(os.Getegid())
	case "namespace_newuser":
		truth.EventType, truth.Qualifier = "namespace", "newuser"
		truth.Operation = "unshare"
		err = unix.Unshare(unix.CLONE_NEWUSER)
	case "rawsock_icmp":
		truth.EventType, truth.Qualifier = "rawsock", "sock_raw"
		var fd int
		fd, err = unix.Socket(unix.AF_INET, unix.SOCK_RAW|unix.SOCK_CLOEXEC, unix.IPPROTO_ICMP)
		if err == nil {
			_ = unix.Close(fd)
		}
	case "memfd_create":
		truth.EventType, truth.Qualifier = "memfd", "-"
		var fd int
		fd, err = unix.MemfdCreate("embra-validation", unix.MFD_CLOEXEC)
		if err == nil {
			_ = unix.Close(fd)
		}
	case "mount_tmpfs":
		truth.EventType, truth.Qualifier, truth.Operation = "mount", "other", "mount"
		target, mkErr := os.MkdirTemp("/tmp", "embra-validation-mount-")
		if mkErr != nil {
			return mkErr
		}
		err = unix.Mount("none", target, "tmpfs", 0, "")
		if err == nil {
			_ = unix.Unmount(target, 0)
		}
		_ = os.Remove(target)
	case "unlink_watched_path":
		truth.EventType, truth.Qualifier, truth.Operation = "unlink", "unlink", "unlink"
		path := "/var/log/embra-validation-" + strconv.Itoa(os.Getpid()) + "-missing"
		err = unix.Unlink(path)
	case "kmod_init_invalid":
		truth.EventType, truth.Qualifier = "kmod", "load"
		// Sıfır baytlık görüntü geçerli bir kernel modülü olamaz. Çağrı yalnız
		// collector'ın init_module enter/exit sözleşmesini ölçer.
		err = unix.InitModule([]byte{}, "")
	case "bpf_prog_load_invalid":
		truth.EventType, truth.Qualifier = "bpf", "prog_load"
		// NULL attr + sıfır boyut geçerli bir BPF programı yükleyemez. Olağan
		// sonuç EPERM/EFAULT/EINVAL'dir; beklenmedik başarıda fd hemen kapanır.
		fd, _, errno := unix.Syscall(unix.SYS_BPF, uintptr(unix.BPF_PROG_LOAD), 0, 0)
		if errno != 0 {
			err = errno
		} else {
			err = unix.Close(int(fd))
		}
	default:
		return fmt.Errorf("bilinmeyen senaryo %q", name)
	}
	truth.Outcome, truth.Errno = outcomeForError(err)

	// İki ring reader'ın process_exec kimliğini güvenlik event'iyle eşlemesi
	// için probe kısa süre hayatta kalır. Ground truth syscall dönüşünden gelir.
	time.Sleep(250 * time.Millisecond)
	return json.NewEncoder(out).Encode(truth)
}

func outcomeForError(err error) (string, int) {
	if err == nil {
		return "success", 0
	}
	var errno syscall.Errno
	if !errors.As(err, &errno) {
		return "failed", 0
	}
	if errno == syscall.EPERM || errno == syscall.EACCES {
		return "denied", int(errno)
	}
	return "failed", int(errno)
}

func validateAPIBase(value string) error {
	u, err := url.Parse(value)
	if err != nil {
		return err
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return errors.New("scheme http veya https olmalı")
	}
	if u.Host == "" {
		return errors.New("host boş olamaz")
	}
	return nil
}

func kernelRelease() string {
	var u unix.Utsname
	if unix.Uname(&u) != nil {
		return ""
	}
	return unix.ByteSliceToString(u.Release[:])
}

func distroName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	return ""
}
