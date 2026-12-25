// Package scoring runs the request classifier behind the request path and turns
// its scores into a risk per identity.
//
// The classifier judges one request at a time and is wrong often enough that a
// single score means little. What counts is an identity that keeps sending
// different suspicious requests that also fail, or that inspection finds
// suspicious too.
package scoring

import (
	"hash/maphash"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/nshekhawat/portcullis/internal/clock"
	"github.com/nshekhawat/portcullis/internal/inspect"
	"github.com/nshekhawat/portcullis/internal/signals"
)

// Model scores the text of one request. Higher means more suspicious.
type Model interface {
	Score(text string) (float64, error)
}

// Results reported to the Observer.
const (
	ResultClean      = "clean"
	ResultSuspicious = "suspicious"
	ResultDropped    = "dropped"
	ResultError      = "error"
)

// Observer is told about scoring. Implementations must be safe for concurrent
// use and must not block.
type Observer interface {
	// RecordScored counts one request by its result.
	RecordScored(result string)
	// RecordInference reports how long one run of the model took.
	RecordInference(d time.Duration)
}

// Options configures a Scorer.
type Options struct {
	Model Model
	// Threshold is the score from which a request is suspicious.
	Threshold float64
	// Workers is how many requests are scored at once.
	Workers int
	// OnSuspect is called when an identity's risk reaches SuspectRisk. It must
	// not block. May be nil.
	OnSuspect func()
	Observer  Observer
	Clock     clock.Clock
}

const (
	// queueSize bounds the requests waiting to be scored.
	queueSize = 4096
	// maxPending bounds how many of them may belong to one identity, so nobody
	// can keep the model from looking at anyone else.
	maxPending = 32
	// cacheSize bounds the remembered scores.
	cacheSize = 65536
	// maxFailures is how many failures in a row mean that the model is broken.
	maxFailures = 3
)

// job is one request waiting to be scored.
type job struct {
	identity     string
	text         string
	corroborated bool
}

// Scorer scores requests in the background. Nothing in it is persisted.
type Scorer struct {
	opts  Options
	seed  maphash.Seed
	queue chan job
	stop  chan struct{}
	wg    sync.WaitGroup

	pendingMu sync.Mutex
	pending   map[string]int

	cache scoreCache
	risks tracker

	healthMu sync.Mutex
	failures int
	err      error
}

// New starts a Scorer.
func New(opts Options) *Scorer { //nolint:gocritic // a startup-time value; copying it once is fine
	if opts.Clock == nil {
		opts.Clock = clock.System()
	}
	s := &Scorer{
		opts:    opts,
		seed:    maphash.MakeSeed(),
		queue:   make(chan job, queueSize),
		stop:    make(chan struct{}),
		pending: make(map[string]int),
		risks:   tracker{records: make(map[string]*record)},
	}
	for range max(opts.Workers, 1) {
		s.wg.Go(s.work)
	}
	return s
}

// Submit queues a served request for scoring. It never blocks: when the scorer
// cannot keep up the request goes unscored. Status is zero when it is unknown.
func (s *Scorer) Submit(identity string, view *inspect.View, status int, threat signals.Threat) {
	if wellKnown(view) {
		return
	}
	if !s.reserve(identity) {
		s.report(ResultDropped)
		return
	}
	select {
	case s.queue <- job{identity: identity, text: view.Text(), corroborated: corroborates(status, threat)}:
	default:
		s.release(identity)
		s.report(ResultDropped)
	}
}

// Risks returns the risk, between 0 and 1, of every identity that has any.
func (s *Scorer) Risks() map[string]float64 {
	return s.risks.levels(s.opts.Clock.Now())
}

// Err returns why the model is failing, or nil while it works. A single failure
// is not reported: only one request went unscored.
func (s *Scorer) Err() error {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if s.failures < maxFailures {
		return nil
	}
	return s.err
}

// ran records the outcome of one run of the model.
func (s *Scorer) ran(err error) {
	s.healthMu.Lock()
	defer s.healthMu.Unlock()
	if s.err = err; err == nil {
		s.failures = 0
	} else {
		s.failures++
	}
}

// Close stops scoring and waits for runs in progress. Requests still queued are
// discarded.
func (s *Scorer) Close() {
	close(s.stop)
	s.wg.Wait()
}

// wellKnown reports whether a request reads a well-known document (RFC 8615).
// Browsers and phones fetch several of those on their own, sites rarely have
// them, and the classifier takes the dot in the path for a hidden file.
func wellKnown(view *inspect.View) bool {
	return strings.HasPrefix(view.Path, "/.well-known/") && view.RawQuery == "" &&
		len(view.Body) == 0 && !strings.Contains(view.Path, "..")
}

// corroborates reports whether something other than the classifier suggests
// that a request was not meant well: it was turned away or broke something, or
// inspection is sure about it. A 401 does not count, an expired session causes
// many. Neither does a mere suspicion of inspection: it and the classifier both
// stumble over the same harmless texts, such as a forum post about SQL.
func corroborates(status int, threat signals.Threat) bool {
	switch status {
	case http.StatusBadRequest, http.StatusForbidden, http.StatusNotFound, http.StatusMethodNotAllowed:
		return true
	}
	return status >= http.StatusInternalServerError ||
		threat != signals.ThreatNone && threat != signals.ThreatSuspicious
}

// reserve claims one of an identity's places in the queue.
func (s *Scorer) reserve(identity string) bool {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	if s.pending[identity] >= maxPending {
		return false
	}
	s.pending[identity]++
	return true
}

// release gives a place back.
func (s *Scorer) release(identity string) {
	s.pendingMu.Lock()
	defer s.pendingMu.Unlock()
	s.pending[identity]--
	if s.pending[identity] <= 0 {
		delete(s.pending, identity)
	}
}

// work scores queued requests until the scorer is closed.
func (s *Scorer) work() {
	for {
		select {
		case <-s.stop:
			return
		case j := <-s.queue:
			s.score(&j)
			s.release(j.identity)
		}
	}
}

// score scores one request and updates the identity's risk.
func (s *Scorer) score(j *job) {
	key := maphash.String(s.seed, shape(j.text))
	score, ok := s.cache.get(key)
	if !ok {
		started := time.Now()
		var err error
		score, err = s.opts.Model.Score(j.text)
		s.ran(err)
		if err != nil {
			s.report(ResultError)
			return
		}
		if s.opts.Observer != nil {
			s.opts.Observer.RecordInference(time.Since(started))
		}
		s.cache.put(key, score)
	}

	suspicious := score >= s.opts.Threshold
	if suspicious {
		s.report(ResultSuspicious)
	} else {
		s.report(ResultClean)
	}
	raised := s.risks.add(j.identity, key, suspicious, j.corroborated, s.opts.Clock.Now())
	if raised && s.opts.OnSuspect != nil {
		s.opts.OnSuspect()
	}
}

// report counts one request.
func (s *Scorer) report(result string) {
	if s.opts.Observer != nil {
		s.opts.Observer.RecordScored(result)
	}
}

// shape reduces a request to what its score depends on, so that reading a
// thousand orders costs one run of the model and counts as one kind of request.
// Every run of digits becomes "0", and every hexadecimal identifier "x".
//
// Only tokens without any words in them are replaced. Otherwise an attacker
// could have a harmless request scored first and hide a harmful one behind it.
func shape(text string) string {
	var b strings.Builder
	b.Grow(len(text))
	for i := 0; i < len(text); {
		start := i
		hexadecimal, digits := true, true
		for i < len(text) && isWord(text[i]) {
			c := text[i]
			digit := '0' <= c && c <= '9'
			digits = digits && digit
			hexadecimal = hexadecimal && (digit || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F')
			i++
		}
		switch token := text[start:i]; {
		case token == "":
			b.WriteByte(text[i])
			i++
		case digits:
			b.WriteByte('0')
		case hexadecimal && len(token) >= 8 && strings.ContainsAny(token, "0123456789"):
			b.WriteByte('x')
		default:
			writeWithoutDigits(&b, token)
		}
	}
	return b.String()
}

// writeWithoutDigits appends a word with its runs of digits replaced.
func writeWithoutDigits(b *strings.Builder, word string) {
	inDigits := false
	for i := range len(word) {
		digit := '0' <= word[i] && word[i] <= '9'
		switch {
		case !digit:
			b.WriteByte(word[i])
		case !inDigits:
			b.WriteByte('0')
		}
		inDigits = digit
	}
}

// isWord reports whether a byte belongs to a word or an identifier.
func isWord(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || c == '_' || c >= 0x80
}

// scoreCache remembers scores by request shape in two generations: when the
// young one is full it replaces the old one. That is close enough to
// least-recently-used and needs no bookkeeping per entry.
type scoreCache struct {
	mu         sync.Mutex
	young, old map[uint64]float64
}

// get returns a remembered score.
func (c *scoreCache) get(key uint64) (float64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if score, ok := c.young[key]; ok {
		return score, true
	}
	score, ok := c.old[key]
	if ok {
		c.insert(key, score)
	}
	return score, ok
}

// put remembers a score.
func (c *scoreCache) put(key uint64, score float64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.insert(key, score)
}

// insert adds an entry to the young generation. The caller holds the lock.
func (c *scoreCache) insert(key uint64, score float64) {
	if c.young == nil || len(c.young) >= cacheSize/2 {
		c.old, c.young = c.young, make(map[uint64]float64)
	}
	c.young[key] = score
}
