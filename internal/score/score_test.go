package score

import "testing"

type expectedRow struct {
	class, qualifier string
	ctx              Context
	base, floor, cap Severity
}

var expectedRows = []expectedRow{
	{ClassPtrace, "write", Context{}, Critical, High, Critical},
	{ClassPtrace, "attach", Context{}, High, Medium, Critical},
	{ClassSetID, "to_root", Context{}, Critical, High, Critical},
	{ClassSetID, "reassert", Context{}, Medium, Low, High},
	{ClassSetID, "drop", Context{}, Info, Info, Low},
	{ClassSetID, "other", Context{}, Low, Info, Medium},
	{ClassSetGID, "to_root", Context{}, High, Medium, Critical},
	{ClassSetGID, "reassert", Context{}, Low, Info, Medium},
	{ClassSetGID, "other", Context{}, Info, Info, Low},
	{ClassKmod, "load", Context{}, High, Medium, Critical},
	{ClassKmod, "delete", Context{}, High, Medium, Critical},
	{ClassBPF, "prog_load", Context{}, High, Medium, Critical},
	{ClassMount, "sandbox", Context{}, Low, Info, Medium},
	{ClassMount, "other", Context{}, Medium, Low, High},
	{ClassNamespace, "newuser", Context{}, High, Medium, Critical},
	{ClassNamespace, "other", Context{}, Medium, Low, High},
	{ClassRawSock, "sock_raw", Context{}, Low, Info, Medium},
	{ClassRawSock, "af_packet", Context{}, Medium, Low, High},
	{ClassUnlink, "unlink", Context{}, High, Medium, Critical},
	{ClassUnlink, "rename", Context{}, High, Medium, Critical},
	{ClassMemfd, "-", Context{}, Info, Info, Low},
	{ClassFileOpen, "/rule/info", Context{FileSeverity: Info}, Info, Info, Low},
	{ClassFileOpen, "/rule/low", Context{FileSeverity: Low}, Low, Info, Medium},
	{ClassFileOpen, "/rule/medium", Context{FileSeverity: Medium}, Medium, Low, High},
	{ClassFileOpen, "/rule/high", Context{FileSeverity: High}, High, Medium, Critical},
	{ClassFileOpen, "/rule/critical", Context{FileSeverity: Critical}, Critical, High, Critical},
}

var testRanks = map[Severity]int{Info: 0, Low: 1, Medium: 2, High: 3, Critical: 4}
var testSeverities = [...]Severity{Info, Low, Medium, High, Critical}

func testStep(severity Severity, delta int) Severity {
	rank := testRanks[severity] + delta
	if rank < 0 {
		rank = 0
	}
	if rank > 4 {
		rank = 4
	}
	return testSeverities[rank]
}

func testMax(left, right Severity) Severity {
	if testRanks[right] > testRanks[left] {
		return right
	}
	return left
}

func testClamp(severity, floor, cap Severity) Severity {
	rank := testRanks[severity]
	if rank < testRanks[floor] {
		rank = testRanks[floor]
	}
	if rank > testRanks[cap] {
		rank = testRanks[cap]
	}
	return testSeverities[rank]
}

func TestNormativeTableOutcomeNoveltyFullCombination(t *testing.T) {
	outcomes := []string{OutcomeSuccess, OutcomeDenied, OutcomeFailed}
	novelties := []string{
		NoveltyNormal, NoveltyNovel, NoveltyLearning,
		NoveltyUnknown, NoveltyDisabled, NoveltyError,
	}
	for _, row := range expectedRows {
		for _, outcome := range outcomes {
			for _, novelty := range novelties {
				name := row.class + "/" + row.qualifier + "/" + outcome + "/" + novelty
				t.Run(name, func(t *testing.T) {
					policy, ok := ClassifyBase(row.class, row.qualifier, row.ctx, outcome)
					if !ok {
						t.Fatal("normatif satır sınıflandırılmadı")
					}
					wantBase, wantFloor := row.base, row.floor
					wantDelta := 0
					wantSeverity := row.base
					switch outcome {
					case OutcomeDenied:
						wantBase = testStep(row.base, -1)
						if floor, protected := map[string]Severity{
							ClassPtrace: Medium, ClassKmod: Medium, ClassBPF: Medium,
						}[row.class]; protected {
							wantFloor = testMax(wantFloor, floor)
						}
						wantBase = testClamp(wantBase, wantFloor, row.cap)
					case OutcomeFailed:
						wantBase, wantSeverity = Low, Low
					default:
						wantBase = testClamp(wantBase, wantFloor, row.cap)
					}
					if outcome != OutcomeFailed {
						switch novelty {
						case NoveltyNormal:
							wantDelta = -1
						case NoveltyNovel:
							wantDelta = 1
						}
						wantSeverity = testClamp(testStep(wantBase, wantDelta), wantFloor, row.cap)
					}
					wantSticky := outcome != OutcomeFailed && (wantBase == High || wantBase == Critical)
					if policy.Base != wantBase || policy.Floor != wantFloor || policy.Cap != row.cap ||
						policy.Sticky != wantSticky || policy.SkipNovelty != (outcome == OutcomeFailed) {
						t.Fatalf("policy=%+v, want base=%s floor=%s cap=%s sticky=%v skip=%v",
							policy, wantBase, wantFloor, row.cap, wantSticky, outcome == OutcomeFailed)
					}
					got, breakdown := Apply(policy, novelty)
					if got != wantSeverity || breakdown.BaseSeverity != wantBase ||
						breakdown.Novelty != novelty || breakdown.NoveltyDelta != wantDelta {
						t.Fatalf("apply=%s breakdown=%+v, want=%s delta=%d", got, breakdown, wantSeverity, wantDelta)
					}
				})
			}
		}
	}
}

func TestClassifyBaseRejectsUnknownInputs(t *testing.T) {
	tests := []struct {
		class, qualifier, outcome string
		ctx                       Context
	}{
		{"unknown", "x", OutcomeSuccess, Context{}},
		{ClassPtrace, "unknown", OutcomeSuccess, Context{}},
		{ClassPtrace, "write", "maybe", Context{}},
		{ClassFileOpen, "/etc/shadow", OutcomeSuccess, Context{}},
		{ClassFileOpen, "", OutcomeSuccess, Context{FileSeverity: High}},
	}
	for _, tt := range tests {
		if policy, ok := ClassifyBase(tt.class, tt.qualifier, tt.ctx, tt.outcome); ok {
			t.Errorf("geçersiz girdi kabul edildi: %+v", policy)
		}
	}
}

func TestSeverityHelpersClampSafely(t *testing.T) {
	if Rank(Severity("bogus")) != -1 || ValidSeverity(Severity("bogus")) {
		t.Fatal("bilinmeyen severity geçerli sayıldı")
	}
	if got := Step(Critical, 5); got != Critical {
		t.Fatalf("üst step=%q", got)
	}
	if got := Step(Info, -5); got != Info {
		t.Fatalf("alt step=%q", got)
	}
	if got := Clamp(Info, High, Low); got != High {
		t.Fatalf("floor>cap güvenli clamp=%q", got)
	}
}
