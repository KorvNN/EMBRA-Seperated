// Package scoring wires execmon identity, novelty state, and the pure score
// table. Shadow mode annotates the canonical event without changing Severity.
package scoring

import (
	"strconv"
	"strings"

	"embra/internal/collector/execmon"
	"embra/internal/event"
	"embra/internal/novelty"
	"embra/internal/score"
)

type Engine struct {
	store *novelty.Store
	mode  *ModeController
}

func New(store *novelty.Store, mode ...*ModeController) *Engine {
	engine := &Engine{store: store}
	if len(mode) > 0 {
		engine.mode = mode[0]
	}
	return engine
}

// Prepare implements execmon.Scorer. Process exec starts fingerprint age;
// whitelisted security events receive shadow fields and success-only learning.
func (e *Engine) Prepare(ev *event.Event, generation execmon.Generation) {
	if ev == nil || e == nil || e.store == nil {
		return
	}
	if ev.Type == event.TypeProcessExec {
		e.store.RecordFingerprint(generation.Fingerprint)
		return
	}
	policy, qualifier, ok := policyForEvent(ev)
	if !ok {
		return
	}
	if ev.Fields == nil {
		ev.Fields = map[string]string{}
	}
	key := novelty.Key{
		Fingerprint: ev.Fields["fp"],
		Class:       ev.Type,
		Qualifier:   qualifier,
	}
	state := e.store.Lookup(key, policy.Sticky)
	shadow, breakdown := score.Apply(policy, string(state))
	mode := e.mode.Status()
	ev.Fields["legacy_severity"] = ev.Severity
	ev.Fields["base_severity"] = string(breakdown.BaseSeverity)
	ev.Fields["novelty"] = breakdown.Novelty
	ev.Fields["novelty_delta"] = strconv.Itoa(breakdown.NoveltyDelta)
	ev.Fields["shadow_severity"] = string(shadow)
	ev.Fields["score_mode"] = string(mode.Effective)
	ev.Fields["score_state"] = string(mode.State)
	if mode.Effective == ModeActive {
		ev.Severity = string(shadow)
	}

	candidate := e.store.Observe(novelty.Observation{
		Key:        key,
		Generation: generationKey(generation),
		Outcome:    ev.Fields["outcome"],
		Sticky:     policy.Sticky,
	})
	if candidate != "" {
		ev.Fields["candidate_key"] = candidate
	}
}

func policyForEvent(ev *event.Event) (score.Policy, string, bool) {
	if ev.Fields == nil {
		return score.Policy{}, "", false
	}
	qualifier := ev.Fields["score_qualifier"]
	ctx := score.Context{}
	if ev.Type == event.TypeFileOpen {
		ctx.FileSeverity = score.Severity(ev.Fields["score_file_severity"])
	}
	policy, ok := score.ClassifyBase(ev.Type, qualifier, ctx, ev.Fields["outcome"])
	return policy, qualifier, ok
}

func generationKey(generation execmon.Generation) string {
	if generation.PID == 0 || generation.StartTime == 0 {
		return ""
	}
	return strconv.FormatUint(uint64(generation.PID), 10) + ":" +
		strconv.FormatUint(generation.StartTime, 10)
}

// VetoingPublisher applies alert veto keys before publishing the alert to the
// lossy bus. This ordering makes veto delivery synchronous and lossless.
func VetoingPublisher(store *novelty.Store, publish func(*event.Event)) func(*event.Event) {
	return func(ev *event.Event) {
		if store != nil && ev != nil && ev.Type == event.TypeAlert {
			store.Veto(alertVetoKeys(ev)...)
		}
		if publish != nil {
			publish(ev)
		}
	}
}

func alertVetoKeys(ev *event.Event) []string {
	if ev == nil || ev.Fields == nil {
		return nil
	}
	seen := map[string]struct{}{}
	keys := make([]string, 0, 2)
	add := func(value string) {
		value = strings.TrimSpace(value)
		if value == "" {
			return
		}
		if _, exists := seen[value]; exists {
			return
		}
		seen[value] = struct{}{}
		keys = append(keys, value)
	}
	add(ev.Fields["candidate_key"])
	for _, key := range strings.Split(ev.Fields["veto_keys"], ",") {
		add(key)
	}
	return keys
}
