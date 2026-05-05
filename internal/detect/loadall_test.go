package detect

import (
	"os"
	"path/filepath"
	"testing"
)

// TestLoadShippedRuleset, repoyla gelen configs/sigma içeriğinin eksiksiz
// derlendiğini doğrular — vetting'den geçen bir kuralın motorda patlaması
// regresyondur.
func TestLoadShippedRuleset(t *testing.T) {
	dir := filepath.Join("..", "..", "configs", "sigma")
	if _, err := os.Stat(dir); err != nil {
		t.Skip("configs/sigma yok")
	}
	rules, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("gömülü ruleset tam yüklenemedi: %v", err)
	}
	if len(rules) < 100 {
		t.Fatalf("beklenenden az kural: %d", len(rules))
	}
	t.Logf("%d kural derlendi", len(rules))
}
