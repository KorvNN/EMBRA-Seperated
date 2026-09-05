// Package severity implements EMBRA'nın statik class × qualifier × outcome
// severity politikasını. Collector veya event bus durumuna bağımlı değildir.
package severity

import "strings"

type Severity string

const (
	Info     Severity = "info"
	Low      Severity = "low"
	Medium   Severity = "medium"
	High     Severity = "high"
	Critical Severity = "critical"
)

const (
	OutcomeSuccess = "success"
	OutcomeDenied  = "denied"
	OutcomeFailed  = "failed"
)

const (
	ClassPtrace    = "ptrace"
	ClassSetID     = "setid"
	ClassSetGID    = "setgid"
	ClassKmod      = "kmod"
	ClassBPF       = "bpf"
	ClassMount     = "mount"
	ClassNamespace = "namespace"
	ClassRawSock   = "rawsock"
	ClassUnlink    = "unlink"
	ClassMemfd     = "memfd"
	ClassFileOpen  = "file_open"
)

// Context yalnız qualifier'ın tek başına taşıyamadığı bounded girdileri
// içerir. FileSeverity, watchlist yol kuralının başarı severity'sidir.
type Context struct {
	FileSeverity Severity
}

type policyKey struct {
	class     string
	qualifier string
}

type policySpec struct {
	severity Severity
}

var policyTable = map[policyKey]policySpec{
	{ClassPtrace, "write"}:      {Critical},
	{ClassPtrace, "attach"}:     {High},
	{ClassSetID, "to_root"}:     {Critical},
	{ClassSetID, "reassert"}:    {Medium},
	{ClassSetID, "drop"}:        {Info},
	{ClassSetID, "other"}:       {Low},
	{ClassSetGID, "to_root"}:    {High},
	{ClassSetGID, "reassert"}:   {Low},
	{ClassSetGID, "other"}:      {Info},
	{ClassKmod, "load"}:         {High},
	{ClassKmod, "delete"}:       {High},
	{ClassBPF, "prog_load"}:     {High},
	{ClassMount, "sandbox"}:     {Low},
	{ClassMount, "other"}:       {Medium},
	{ClassNamespace, "newuser"}: {High},
	{ClassNamespace, "other"}:   {Medium},
	{ClassRawSock, "sock_raw"}:  {Low},
	{ClassRawSock, "af_packet"}: {Medium},
	{ClassUnlink, "unlink"}:     {High},
	{ClassUnlink, "rename"}:     {High},
	{ClassMemfd, "-"}:           {Info},
}

// Classify resolves the class/qualifier/context row and applies syscall outcome
// semantics. Denied is one step lower; failed is always low.
func Classify(class, qualifier string, ctx Context, outcome string) (Severity, bool) {
	class = strings.TrimSpace(class)
	qualifier = strings.TrimSpace(qualifier)
	outcome = strings.TrimSpace(outcome)
	var spec policySpec
	var ok bool
	if class == ClassFileOpen {
		if qualifier == "" || !ValidSeverity(ctx.FileSeverity) {
			return "", false
		}
		spec = policySpec{severity: ctx.FileSeverity}
		ok = true
	} else {
		spec, ok = policyTable[policyKey{class: class, qualifier: qualifier}]
	}
	if !ok {
		return "", false
	}

	switch outcome {
	case "", OutcomeSuccess:
		return spec.severity, true
	case OutcomeDenied:
		return Step(spec.severity, -1), true
	case OutcomeFailed:
		return Low, true
	default:
		return "", false
	}
}

func ValidSeverity(severity Severity) bool {
	return Rank(severity) >= 0
}

func Rank(severity Severity) int {
	switch severity {
	case Info:
		return 0
	case Low:
		return 1
	case Medium:
		return 2
	case High:
		return 3
	case Critical:
		return 4
	default:
		return -1
	}
}

func Step(severity Severity, delta int) Severity {
	rank := Rank(severity)
	if rank < 0 {
		rank = 0
	}
	rank += delta
	if rank < 0 {
		rank = 0
	}
	if rank > 4 {
		rank = 4
	}
	return [...]Severity{Info, Low, Medium, High, Critical}[rank]
}
