package novelty

import (
	"sort"
	"time"
)

type FingerprintView struct {
	Fingerprint string    `json:"fp"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
}

type BehaviorView struct {
	Behavior
	State State `json:"state"`
}

type View struct {
	Health       Health            `json:"health"`
	Fingerprints []FingerprintView `json:"fingerprints"`
	Behaviors    []BehaviorView    `json:"behaviors"`
}

// View, store'u değiştirmeden API için kararlı ve sıralı bir görüntü üretir.
// Behavior state'i non-sticky taban durumudur; canlı scoring sticky sonucunu
// Lookup'a ayrıca vererek onay şartını uygular.
func (s *Store) View() View {
	s.mu.RLock()
	defer s.mu.RUnlock()
	now := s.now()
	fingerprints := make([]FingerprintView, 0, len(s.fpMeta))
	for fp, meta := range s.fpMeta {
		fingerprints = append(fingerprints, FingerprintView{
			Fingerprint: fp, FirstSeen: meta.FirstSeen, LastSeen: meta.LastSeen,
		})
	}
	sort.Slice(fingerprints, func(i, j int) bool {
		return fingerprints[i].Fingerprint < fingerprints[j].Fingerprint
	})
	behaviors := make([]BehaviorView, 0, len(s.behaviors))
	for _, behavior := range s.behaviors {
		behaviors = append(behaviors, BehaviorView{
			Behavior: *behavior,
			State:    s.stateLocked(behavior.Key, false, now),
		})
	}
	sort.Slice(behaviors, func(i, j int) bool {
		left, right := behaviors[i].Key, behaviors[j].Key
		if left.Fingerprint != right.Fingerprint {
			return left.Fingerprint < right.Fingerprint
		}
		if left.Class != right.Class {
			return left.Class < right.Class
		}
		return left.Qualifier < right.Qualifier
	})
	return View{Health: s.healthLocked(), Fingerprints: fingerprints, Behaviors: behaviors}
}

func (s *Store) stateLocked(key Key, sticky bool, now time.Time) State {
	if !s.enabled {
		return StateDisabled
	}
	if s.storeError != nil {
		return StateError
	}
	if !validFingerprint(key.Fingerprint) {
		return StateUnknown
	}
	if sticky && !s.approvedLocked(key) {
		return StateNovel
	}
	if s.approvedLocked(key) {
		return StateNormal
	}
	meta := s.fpMeta[key.Fingerprint]
	if meta == nil {
		return StateUnknown
	}
	if now.Sub(meta.FirstSeen) < s.learnWindow {
		return StateLearning
	}
	if behavior := s.behaviors[key]; behavior != nil && behavior.Learned {
		return StateNormal
	}
	return StateNovel
}
