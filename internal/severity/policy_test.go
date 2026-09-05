package severity

import "testing"

type expectedRow struct {
	class, qualifier string
	ctx              Context
	success          Severity
}

var expectedRows = []expectedRow{
	{ClassPtrace, "write", Context{}, Critical},
	{ClassPtrace, "attach", Context{}, High},
	{ClassSetID, "to_root", Context{}, Critical},
	{ClassSetID, "reassert", Context{}, Medium},
	{ClassSetID, "drop", Context{}, Info},
	{ClassSetID, "other", Context{}, Low},
	{ClassSetGID, "to_root", Context{}, High},
	{ClassSetGID, "reassert", Context{}, Low},
	{ClassSetGID, "other", Context{}, Info},
	{ClassKmod, "load", Context{}, High},
	{ClassKmod, "delete", Context{}, High},
	{ClassBPF, "prog_load", Context{}, High},
	{ClassMount, "sandbox", Context{}, Low},
	{ClassMount, "other", Context{}, Medium},
	{ClassNamespace, "newuser", Context{}, High},
	{ClassNamespace, "other", Context{}, Medium},
	{ClassRawSock, "sock_raw", Context{}, Low},
	{ClassRawSock, "af_packet", Context{}, Medium},
	{ClassUnlink, "unlink", Context{}, High},
	{ClassUnlink, "rename", Context{}, High},
	{ClassMemfd, "-", Context{}, Info},
	{ClassFileOpen, "/rule/info", Context{FileSeverity: Info}, Info},
	{ClassFileOpen, "/rule/low", Context{FileSeverity: Low}, Low},
	{ClassFileOpen, "/rule/medium", Context{FileSeverity: Medium}, Medium},
	{ClassFileOpen, "/rule/high", Context{FileSeverity: High}, High},
	{ClassFileOpen, "/rule/critical", Context{FileSeverity: Critical}, Critical},
}

func TestStaticSeverityTableAllOutcomes(t *testing.T) {
	for _, row := range expectedRows {
		for _, outcome := range []string{OutcomeSuccess, OutcomeDenied, OutcomeFailed} {
			name := row.class + "/" + row.qualifier + "/" + outcome
			t.Run(name, func(t *testing.T) {
				got, ok := Classify(row.class, row.qualifier, row.ctx, outcome)
				if !ok {
					t.Fatal("statik severity satırı sınıflandırılmadı")
				}
				want := row.success
				switch outcome {
				case OutcomeDenied:
					want = Step(want, -1)
				case OutcomeFailed:
					want = Low
				}
				if got != want {
					t.Fatalf("severity=%s, want=%s", got, want)
				}
			})
		}
	}
}

func TestClassifyRejectsUnknownInputs(t *testing.T) {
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
		if severity, ok := Classify(tt.class, tt.qualifier, tt.ctx, tt.outcome); ok {
			t.Errorf("geçersiz girdi kabul edildi: %s", severity)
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
}
