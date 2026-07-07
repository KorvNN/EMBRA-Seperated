package collector

import (
	"os"
	"testing"
)

func TestParseProcessStatus(t *testing.T) {
	data := []byte("Name:\tbash\nState:\tS (sleeping)\nPPid:\t123\nUid:\t1000\t1000\t1000\t1000\n")
	name, ppid, uid, state := parseProcessStatus(data)
	if name != "bash" || ppid != 123 || uid != "1000" || state != "S (sleeping)" {
		t.Fatalf("beklenmeyen parse sonucu: name=%q ppid=%d uid=%q state=%q", name, ppid, uid, state)
	}
}

func TestParseProcessStatusToleratesMissingAndMalformedFields(t *testing.T) {
	data := []byte("Name:\tworker thread\nPPid:\t-1\nUid:\nIgnored:\tvalue\n")
	name, ppid, uid, state := parseProcessStatus(data)
	if name != "worker thread" || ppid != 0 || uid != "" || state != "" {
		t.Fatalf("bozuk alanlar sıfır değerinde kalmalı: name=%q ppid=%d uid=%q state=%q", name, ppid, uid, state)
	}
}

func TestLinkTreeBuildsParentChildHierarchy(t *testing.T) {
	nodes := map[uint32]*ProcessNode{
		1:  {PID: 1, PPID: 0, Name: "init"},
		10: {PID: 10, PPID: 1, Name: "parent"},
		11: {PID: 11, PPID: 10, Name: "child"},
		20: {PID: 20, PPID: 999, Name: "orphan"},
	}

	roots := linkTree(nodes)
	rootSet := make(map[uint32]bool, len(roots))
	for _, r := range roots {
		rootSet[r.PID] = true
	}
	if len(roots) != 2 || !rootSet[1] || !rootSet[20] {
		t.Fatalf("beklenmeyen kökler: %+v", rootSet)
	}
	if nodes[1].Children[10] != nodes[10] || nodes[10].Children[11] != nodes[11] {
		t.Fatalf("ebeveyn/çocuk bağlantısı kurulmadı: init=%+v parent=%+v",
			nodes[1].Children, nodes[10].Children)
	}
	if nodes[20].Children == nil {
		t.Fatal("children haritası nil olmamalı")
	}
}

func TestLinkTreeTreatsSelfParentAsRoot(t *testing.T) {
	node := &ProcessNode{PID: 7, PPID: 7, Name: "self"}
	roots := linkTree(map[uint32]*ProcessNode{7: node})
	if len(roots) != 1 || roots[0] != node || len(node.Children) != 0 {
		t.Fatalf("kendi ebeveyni olan süreç kök kalmalı: roots=%+v children=%+v", roots, node.Children)
	}
}

func TestLinkTreeEmpty(t *testing.T) {
	if roots := linkTree(nil); len(roots) != 0 {
		t.Fatalf("boş tablonun kökü olmamalı: %+v", roots)
	}
}

func TestListPIDsAndCurrentProcessInfo(t *testing.T) {
	wantPID := uint32(os.Getpid())
	found := false
	for _, pid := range listPIDs() {
		if pid == wantPID {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("mevcut PID %d /proc listesinde bulunamadı", wantPID)
	}

	name, _, username, state := getProcessInfo(wantPID)
	if name == "" || name == "bilinmiyor" || username == "" || state == "" {
		t.Fatalf("mevcut süreç bilgisi okunamadı: name=%q user=%q state=%q", name, username, state)
	}
}

func TestBuildNodesWithoutEBPF(t *testing.T) {
	pid := uint32(os.Getpid())
	nodes := buildNodes(nil)
	node, ok := nodes[pid]
	if !ok {
		t.Fatalf("mevcut PID %d node tablosunda yok", pid)
	}
	if node.Syscalls == nil || len(node.Syscalls) != 0 || node.Children == nil {
		t.Fatalf("eBPF olmadan boş ve nil-olmayan haritalar bekleniyordu: %+v", node)
	}

	flat := FlatList(nil)
	if len(flat) == 0 {
		t.Fatal("canlı /proc düz listesi boş olmamalı")
	}
	if roots := GetTree(nil); len(roots) == 0 {
		t.Fatal("canlı /proc ağacının en az bir kökü olmalı")
	}
}
