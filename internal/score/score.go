// Package score implements EMBRA'nın saf risk × outcome × novelty severity
// motorunu. Collector, store veya event bus durumuna bağımlı değildir.
package score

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
	NoveltyNormal   = "normal"
	NoveltyNovel    = "novel"
	NoveltyLearning = "learning"
	NoveltyUnknown  = "unknown"
	NoveltyDisabled = "disabled"
	NoveltyError    = "error"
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

type Policy struct {
	Base        Severity `json:"base"`
	Floor       Severity `json:"floor"`
	Cap         Severity `json:"cap"`
	Sticky      bool     `json:"sticky"`
	SkipNovelty bool     `json:"skip_novelty"`
}

type Breakdown struct {
	BaseSeverity Severity `json:"base_severity"`
	Novelty      string   `json:"novelty"`
	NoveltyDelta int      `json:"novelty_delta"`
}

type policyKey struct {
	class     string
	qualifier string
}

type policySpec struct {
	base  Severity
	floor Severity
	cap   Severity
}

var policyTable = map[policyKey]policySpec{
	{ClassPtrace, "write"}:      {Critical, High, Critical},
	{ClassPtrace, "attach"}:     {High, Medium, Critical},
	{ClassSetID, "to_root"}:     {Critical, High, Critical},
	{ClassSetID, "reassert"}:    {Medium, Low, High},
	{ClassSetID, "drop"}:        {Info, Info, Low},
	{ClassSetID, "other"}:       {Low, Info, Medium},
	{ClassSetGID, "to_root"}:    {High, Medium, Critical},
	{ClassSetGID, "reassert"}:   {Low, Info, Medium},
	{ClassSetGID, "other"}:      {Info, Info, Low},
	{ClassKmod, "load"}:         {High, Medium, Critical},
	{ClassKmod, "delete"}:       {High, Medium, Critical},
	{ClassBPF, "prog_load"}:     {High, Medium, Critical},
	{ClassMount, "sandbox"}:     {Low, Info, Medium},
	{ClassMount, "other"}:       {Medium, Low, High},
	{ClassNamespace, "newuser"}: {High, Medium, Critical},
	{ClassNamespace, "other"}:   {Medium, Low, High},
	{ClassRawSock, "sock_raw"}:  {Low, Info, Medium},
	{ClassRawSock, "af_packet"}: {Medium, Low, High},
	{ClassUnlink, "unlink"}:     {High, Medium, Critical},
	{ClassUnlink, "rename"}:     {High, Medium, Critical},
	{ClassMemfd, "-"}:           {Info, Info, Low},
}

var deniedFloor = map[string]Severity{
	ClassPtrace: Medium,
	ClassKmod:   Medium,
	ClassBPF:    Medium,
}

// ClassifyBase resolves the normative class/qualifier/context row, applies
// outcome semantics, and returns the policy consumed by novelty.Lookup+Apply.
func ClassifyBase(class, qualifier string, ctx Context, outcome string) (Policy, bool) {
	class = strings.TrimSpace(class)
	qualifier = strings.TrimSpace(qualifier)
	outcome = strings.TrimSpace(outcome)
	var spec policySpec
	var ok bool
	if class == ClassFileOpen {
		if qualifier == "" || !ValidSeverity(ctx.FileSeverity) {
			return Policy{}, false
		}
		spec = policySpec{
			base:  ctx.FileSeverity,
			floor: Step(ctx.FileSeverity, -1),
			cap:   Step(ctx.FileSeverity, 1),
		}
		ok = true
	} else {
		spec, ok = policyTable[policyKey{class: class, qualifier: qualifier}]
	}
	if !ok {
		return Policy{}, false
	}

	policy := Policy{Base: spec.base, Floor: spec.floor, Cap: spec.cap}
	switch outcome {
	case "", OutcomeSuccess:
		// Boş outcome geriye-uyumlu success'tir; A0 sonrası event'ler alanı taşır.
	case OutcomeDenied:
		policy.Base = Step(policy.Base, -1)
		if floor := deniedFloor[class]; Rank(floor) > Rank(policy.Floor) {
			policy.Floor = floor
		}
	case OutcomeFailed:
		policy.Base = Low
		policy.Sticky = false
		policy.SkipNovelty = true
		return policy, true
	default:
		return Policy{}, false
	}
	policy.Base = Clamp(policy.Base, policy.Floor, policy.Cap)
	policy.Sticky = policy.Base == High || policy.Base == Critical
	return policy, true
}

// Apply applies only the novelty delta, then the policy floor/cap. Failed
// outcomes have SkipNovelty and remain fixed low even when their class floor is
// higher.
func Apply(policy Policy, novelty string) (Severity, Breakdown) {
	delta := 0
	if !policy.SkipNovelty {
		switch novelty {
		case NoveltyNovel:
			delta = 1
		case NoveltyNormal:
			delta = -1
		}
	}
	severity := policy.Base
	if !policy.SkipNovelty {
		severity = Clamp(Step(severity, delta), policy.Floor, policy.Cap)
	}
	return severity, Breakdown{BaseSeverity: policy.Base, Novelty: novelty, NoveltyDelta: delta}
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

func Clamp(severity, floor, cap Severity) Severity {
	rank := Rank(severity)
	floorRank, capRank := Rank(floor), Rank(cap)
	if rank < 0 {
		rank = 0
	}
	if floorRank < 0 {
		floorRank = 0
	}
	if capRank < floorRank {
		capRank = floorRank
	}
	if rank < floorRank {
		rank = floorRank
	}
	if rank > capRank {
		rank = capRank
	}
	return [...]Severity{Info, Low, Medium, High, Critical}[rank]
}
