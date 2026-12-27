package agent

import (
	"slices"
	"strconv"
	"sync"
)

// RawHTTP's desync_probe already computes, for each framing variant it
// compiles, whether the follower request's answer after the carrier+smuggled
// pair differs from that follower's own clean baseline (BaselineMatch,
// StatusChanged, HeadersChanged, SkeletonChanged, Deviation - see
// wire.DesyncProbe). That comparison happens once, inside the tool call, and
// is not itself part of the recorded traffic a later report_finding cites.
// This registry keeps it, in memory only, the same way raceBatches keeps
// what RaceHTTP released together: by the follower exchange's own ID, so the
// oracle can look a cited exchange back up to the deviation it was part of.

const (
	maxSmugglingEntriesPerTask = 64
	maxSmugglingEntries        = 1024
)

type smugglingDeviation struct {
	task               string
	followerExchangeID string
	baselineExchangeID string
	variant            string
	baselineMatch      bool // the follower answered exactly like its own clean baseline
	statusChanged      bool
	headersChanged     bool
	skeletonChanged    bool
	deviation          string
}

type smugglingRegistry struct {
	mu      sync.Mutex
	entries []*smugglingDeviation // the oldest first, never changed once added
}

var smugglingDeviations smugglingRegistry

func (r *smugglingRegistry) add(d *smugglingDeviation) {
	r.mu.Lock()
	defer r.mu.Unlock()
	first, count := -1, 0
	for i, old := range r.entries {
		if old.task == d.task {
			if first < 0 {
				first = i
			}
			count++
		}
	}
	switch {
	case count >= maxSmugglingEntriesPerTask:
		r.entries = slices.Delete(r.entries, first, first+1)
	case len(r.entries) >= maxSmugglingEntries:
		r.entries = slices.Delete(r.entries, 0, 1)
	}
	r.entries = append(r.entries, d)
}

// find returns the deviation of the task that holds this follower exchange,
// nil without one.
func (r *smugglingRegistry) find(task, exchangeID string) *smugglingDeviation {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, d := range r.entries {
		if d.task == task && d.followerExchangeID == exchangeID {
			return d
		}
	}
	return nil
}

// DropSmugglingDeviations forgets the entries of a deleted task.
func DropSmugglingDeviations(taskID int64) {
	smugglingDeviations.mu.Lock()
	defer smugglingDeviations.mu.Unlock()
	task := strconv.FormatInt(taskID, 10)
	smugglingDeviations.entries = slices.DeleteFunc(smugglingDeviations.entries, func(d *smugglingDeviation) bool { return d.task == task })
}

const impactClassSmuggling = "request_smuggling"

// judgeSmuggling reads, for each cited proof, the desync_probe deviation
// registered under its own exchange ID. It is shown once any cited follower
// exchange was registered with a real deviation from its own clean baseline;
// it refuses only when every cited follower exchange was registered and none
// of them deviated (the probe ran, and the target's framing held); a proof
// whose exchange was never registered - a manually built raw_wire smuggling
// attempt, or an exchange from a run this registry has since evicted - is a
// doubt, not a refusal, since nothing here contradicts the claim.
func judgeSmuggling(cited []citedExchange) impactVerdict {
	proofs := impactProofs(cited)
	if len(proofs) == 0 {
		return onlyBaseline("request smuggling")
	}
	registered, deviated := 0, false
	for _, p := range proofs {
		if p.smuggling == nil {
			continue
		}
		registered++
		if !p.smuggling.baselineMatch {
			deviated = true
		}
	}
	if deviated {
		return impactVerdict{}
	}
	if registered == 0 {
		return impactVerdict{doubt: "the cited exchanges hold no desync_probe result to check. Cite the follower exchange that RawHTTP's desync_probe recorded for a variant, so its recorded deviation from that follower's own clean baseline can be checked."}
	}
	return impactVerdict{refuse: "request smuggling is claimed, but every desync_probe variant cited answered its follower exactly like that follower's own clean baseline: " + impactStatuses(proofs) + "."}
}
