package scoring

import (
	"math"
	"sync"
	"time"
)

// SuspectRisk is the risk from which an identity is worth judging. It takes
// three different suspicious requests, at least two of them corroborated.
const SuspectRisk = 0.6

const (
	// riskWindow is how long a suspicious request is held against an identity.
	// It is much longer than the signals window because an attacker that thinks
	// between requests is slow.
	riskWindow = 15 * time.Minute
	// maxHits bounds the suspicious requests remembered per identity.
	maxHits = 16
	// maxRecords bounds the identities with a record.
	maxRecords = 50_000

	// uncorroboratedWeight is what a suspicious request counts when nothing but
	// the classifier speaks against it, and maxUncorroborated what all of those
	// can add up to: never enough to make a suspect on their own.
	uncorroboratedWeight = 0.25
	maxUncorroborated    = 1.0
	// riskScale turns the summed weight into a risk: 3 gives 0.74, 6 gives 0.93.
	riskScale = 2.2

	// minShare is the share of an identity's recent requests that must be
	// suspicious and corroborated. An address shared by many people collects a
	// few such requests every day without anyone attacking.
	minShare = 0.02
	// shareRequests is how many requests "recent" means.
	shareRequests = 1024
)

// hit is one kind of suspicious request.
type hit struct {
	shape        uint64
	at           time.Time
	corroborated bool
}

// record is what is held against one identity. It exists from the first
// suspicious request until the last one is forgotten.
type record struct {
	hits []hit
	// total and against count recent requests and the corroborated suspicious
	// ones among them, repetitions included.
	total, against int
}

// tracker keeps the records.
type tracker struct {
	mu      sync.Mutex
	records map[string]*record
}

// add counts one scored request. It reports whether that made the identity a
// suspect.
func (t *tracker) add(identity string, shape uint64, suspicious, corroborated bool, now time.Time) bool {
	t.mu.Lock()
	defer t.mu.Unlock()

	r := t.records[identity]
	if r == nil {
		if !suspicious {
			return false
		}
		if len(t.records) >= maxRecords {
			// Map iteration starts anywhere, so this forgets a random record.
			for other := range t.records {
				delete(t.records, other)
				break
			}
		}
		r = &record{}
		t.records[identity] = r
	}

	before := r.level(now)
	r.total++
	if r.total >= shareRequests {
		r.total, r.against = r.total/2, r.against/2
	}
	if !suspicious {
		return false
	}
	if corroborated {
		r.against++
	}
	r.remember(hit{shape: shape, at: now, corroborated: corroborated})
	return before < SuspectRisk && r.level(now) >= SuspectRisk
}

// remember adds a hit, or refreshes the one for the same kind of request.
func (r *record) remember(h hit) {
	for i := range r.hits {
		if r.hits[i].shape == h.shape {
			r.hits[i].at = h.at
			r.hits[i].corroborated = r.hits[i].corroborated || h.corroborated
			return
		}
	}
	if len(r.hits) == maxHits {
		oldest := 0
		for i := range r.hits {
			if r.hits[i].at.Before(r.hits[oldest].at) {
				oldest = i
			}
		}
		r.hits[oldest] = h
		return
	}
	r.hits = append(r.hits, h)
}

// level returns the risk a record amounts to.
func (r *record) level(now time.Time) float64 {
	if float64(r.against) < minShare*float64(r.total) {
		return 0
	}
	var corroborated, alone float64
	for _, h := range r.hits {
		switch {
		case now.Sub(h.at) > riskWindow:
		case h.corroborated:
			corroborated++
		default:
			alone += uncorroboratedWeight
		}
	}
	return 1 - math.Exp(-(corroborated+min(alone, maxUncorroborated))/riskScale)
}

// levels returns the risk of every identity that has any, and drops the records
// that no longer hold anything.
func (t *tracker) levels(now time.Time) map[string]float64 {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make(map[string]float64)
	for identity, r := range t.records {
		live := false
		for _, h := range r.hits {
			live = live || now.Sub(h.at) <= riskWindow
		}
		if !live {
			delete(t.records, identity)
			continue
		}
		if level := r.level(now); level > 0 {
			out[identity] = level
		}
	}
	return out
}
