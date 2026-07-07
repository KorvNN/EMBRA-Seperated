// internal/collector/stats.go
//
// /proc üzerinden process tree'yi kurar ve eBPF syscall sayaç map'inden
// her process için syscall istatistiklerini ekler.
package collector

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"strings"

	"embra/internal/ebpf"
)

// ProcessNode, tek bir süreci ve alt süreçlerini temsil eder.
type ProcessNode struct {
	PID      uint32                  `json:"pid"`
	PPID     uint32                  `json:"ppid"`
	Name     string                  `json:"name"`
	User     string                  `json:"user"`
	State    string                  `json:"state"` // "R (running)", "S (sleeping)", "Z (zombie)"...
	Syscalls map[string]uint64       `json:"syscalls"`
	Children map[uint32]*ProcessNode `json:"children"`
}

// GetTree, eBPF map'i ve /proc'u birleştirip process tree'nin kök
// düğümlerini döndürür.
func GetTree(objs *ebpf.SyscallCounterObjects) []*ProcessNode {
	return linkTree(buildNodes(objs))
}

// linkTree, düz PID tablosunu PPID ilişkileriyle ağaca bağlar. /proc veya
// eBPF erişimi yapmadığı için ağaç mantığı ayrı olarak test edilebilir.
func linkTree(nodeMap map[uint32]*ProcessNode) []*ProcessNode {
	// PPID ilişkilerine göre ağacı kur; ebeveyni olmayanlar köktür.
	var roots []*ProcessNode
	for pid, node := range nodeMap {
		if node.Children == nil {
			node.Children = make(map[uint32]*ProcessNode)
		}
		if parent, ok := nodeMap[node.PPID]; ok && node.PPID != pid {
			if parent.Children == nil {
				parent.Children = make(map[uint32]*ProcessNode)
			}
			parent.Children[pid] = node
		} else {
			roots = append(roots, node)
		}
	}
	return roots
}

// FlatList, tüm süreçleri düz bir liste olarak döndürür (ağaç kurmadan).
// Rules engine bunu syscall profili olarak kullanır.
func FlatList(objs *ebpf.SyscallCounterObjects) []*ProcessNode {
	nodeMap := buildNodes(objs)
	out := make([]*ProcessNode, 0, len(nodeMap))
	for _, node := range nodeMap {
		out = append(out, node)
	}
	return out
}

// buildNodes, eBPF syscall map'i ile /proc'u birleştirip PID -> düğüm
// haritasını oluşturur (ağaç bağları kurulmadan).
func buildNodes(objs *ebpf.SyscallCounterObjects) map[uint32]*ProcessNode {
	// 1. eBPF map'inden PID -> syscall adı -> sayı tablosunu çıkar.
	syscallsByPID := make(map[uint32]map[string]uint64)
	if objs != nil && objs.SyscallCountMap != nil {
		var key ebpf.SyscallCounterEventKey
		var count uint64
		iter := objs.SyscallCountMap.Iterate()
		for iter.Next(&key, &count) {
			name := getSyscallName(key.SyscallId)
			m := syscallsByPID[key.Pid]
			if m == nil {
				m = make(map[string]uint64)
				syscallsByPID[key.Pid] = m
			}
			m[name] += count
		}
	}

	// 2. /proc'tan tüm süreçleri okuyup düğümleri oluştur.
	nodeMap := make(map[uint32]*ProcessNode)
	for _, pid := range listPIDs() {
		name, ppid, username, state := getProcessInfo(pid)
		syscalls := syscallsByPID[pid]
		if syscalls == nil {
			syscalls = make(map[string]uint64)
		}
		nodeMap[pid] = &ProcessNode{
			PID:      pid,
			PPID:     ppid,
			Name:     name,
			User:     username,
			State:    state,
			Syscalls: syscalls,
			Children: make(map[uint32]*ProcessNode),
		}
	}
	return nodeMap
}

// listPIDs, /proc altındaki sayısal dizinleri (PID'leri) döndürür.
func listPIDs() []uint32 {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var pids []uint32
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		if p, err := strconv.Atoi(e.Name()); err == nil {
			pids = append(pids, uint32(p))
		}
	}
	return pids
}

// getProcessInfo, /proc/<pid>/status dosyasından süreç meta verisini okur.
func getProcessInfo(pid uint32) (name string, ppid uint32, username string, state string) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid))
	if err != nil {
		return "bilinmiyor", 0, "bilinmiyor", "bilinmiyor"
	}
	name, ppid, uid, state := parseProcessStatus(data)

	username = uid
	if u, err := user.LookupId(uid); err == nil {
		username = u.Username
	}
	return name, ppid, username, state
}

// parseProcessStatus, /proc/<pid>/status içeriğinden EMBRA'nın kullandığı
// alanları ayrıştırır. Bilinmeyen veya bozuk alanlar sıfır değerinde kalır.
func parseProcessStatus(data []byte) (name string, ppid uint32, uid string, state string) {
	for _, line := range strings.Split(string(data), "\n") {
		switch {
		case strings.HasPrefix(line, "Name:\t"):
			name = strings.TrimSpace(strings.TrimPrefix(line, "Name:\t"))
		case strings.HasPrefix(line, "PPid:\t"):
			if p, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "PPid:\t")), 10, 32); err == nil {
				ppid = uint32(p)
			}
		case strings.HasPrefix(line, "State:\t"):
			state = strings.TrimSpace(strings.TrimPrefix(line, "State:\t"))
		case strings.HasPrefix(line, "Uid:\t"):
			if parts := strings.Fields(line); len(parts) > 1 {
				uid = parts[1]
			}
		}
	}
	return name, ppid, uid, state
}
