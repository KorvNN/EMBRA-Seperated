package ebpf

import (
	"errors"
	"strings"
	"testing"
)

func TestLoadAndAttachReturnsMemlockError(t *testing.T) {
	want := errors.New("izin yok")
	original := removeMemlock
	removeMemlock = func() error { return want }
	t.Cleanup(func() { removeMemlock = original })

	objs, links, err := LoadAndAttach()
	if objs != nil || links != nil {
		t.Fatalf("memlock hatasında kaynak döndü: objs=%v links=%v", objs, links)
	}
	if !errors.Is(err, want) {
		t.Fatalf("sarılmış hata bekleniyordu: %v", err)
	}
	if !strings.Contains(err.Error(), "memlock") {
		t.Fatalf("hata bağlam içermiyor: %v", err)
	}
}
