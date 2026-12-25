package scoring

import (
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nshekhawat/portcullis/internal/clock"
	"github.com/nshekhawat/portcullis/internal/inspect"
	"github.com/nshekhawat/portcullis/internal/signals"
)

// fakeModel finds every request with "evil" in it suspicious.
type fakeModel struct {
	runs    atomic.Int64
	broken  atomic.Bool
	blocked chan struct{} // when set, Score waits for it
}

func (m *fakeModel) Score(text string) (float64, error) {
	m.runs.Add(1)
	if m.blocked != nil {
		<-m.blocked
	}
	if m.broken.Load() {
		return 0, errors.New("broken")
	}
	if strings.Contains(text, "evil") {
		return 3, nil
	}
	return -3, nil
}

// counter counts results by name.
type counter struct {
	mu      sync.Mutex
	results map[string]int
}

func (c *counter) RecordScored(result string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.results == nil {
		c.results = make(map[string]int)
	}
	c.results[result]++
}

func (c *counter) RecordInference(time.Duration) {}

func (c *counter) get(result string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.results[result]
}

func (c *counter) total() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, v := range c.results {
		n += v
	}
	return n
}

type fixture struct {
	*Scorer
	model    *fakeModel
	seen     *counter
	clk      *clock.Fake
	suspects atomic.Int64
	sent     int
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{model: &fakeModel{}, seen: &counter{}, clk: clock.NewFake(time.Date(2026, 9, 20, 12, 0, 0, 0, time.UTC))}
	f.Scorer = New(Options{
		Model: f.model, Threshold: 2, Observer: f.seen, Clock: f.clk,
		OnSuspect: func() { f.suspects.Add(1) },
	})
	t.Cleanup(f.Close)
	return f
}

// send submits requests and waits until all of them have a result.
func (f *fixture) send(t *testing.T, identity string, status int, targets ...string) {
	t.Helper()
	for _, target := range targets {
		f.Submit(identity, inspect.Describe(http.MethodGet, target, ""), status, signals.ThreatNone)
		f.sent++
		require.Eventually(t, func() bool { return f.seen.total() == f.sent }, 5*time.Second, 50*time.Microsecond)
	}
}

func TestRisk_NeedsDifferentFailingRequests(t *testing.T) {
	f := newFixture(t)

	f.send(t, "loop", 404, "/evil", "/evil", "/evil", "/evil", "/evil")
	assert.Less(t, f.Risks()["loop"], SuspectRisk, "one request in a loop is one suspicion")

	f.send(t, "served", 200, "/evil/a", "/evil/b", "/evil/c", "/evil/d", "/evil/e", "/evil/f", "/evil/g", "/evil/h")
	assert.Less(t, f.Risks()["served"], SuspectRisk, "the classifier alone never makes a suspect")

	f.send(t, "expired", 401, "/evil/a", "/evil/b", "/evil/c", "/evil/d")
	assert.Less(t, f.Risks()["expired"], SuspectRisk, "an expired session is not an attack")
	assert.Zero(t, f.suspects.Load())

	f.send(t, "attacker", 404, "/evil/a", "/evil/b")
	assert.Less(t, f.Risks()["attacker"], SuspectRisk)
	f.send(t, "attacker", 404, "/evil/c")
	assert.Greater(t, f.Risks()["attacker"], SuspectRisk)
	assert.Equal(t, int64(1), f.suspects.Load())
	f.send(t, "attacker", 404, "/evil/d", "/evil/e", "/evil/f")
	assert.Greater(t, f.Risks()["attacker"], 0.9)
	assert.Equal(t, int64(1), f.suspects.Load(), "becoming a suspect is reported once")

	assert.NotContains(t, f.Risks(), "stranger")
}

func TestRisk_InspectionCorroborates(t *testing.T) {
	for threat, want := range map[signals.Threat]bool{
		signals.ThreatExploit:    true,
		signals.ThreatSuspicious: false, // both misread the same harmless texts
	} {
		f := newFixture(t)
		for i, target := range []string{"/evil/a", "/evil/b", "/evil/c"} {
			f.Submit("x", inspect.Describe(http.MethodGet, target, ""), http.StatusOK, threat)
			require.Eventually(t, func() bool { return f.seen.total() == i+1 }, 5*time.Second, 50*time.Microsecond)
		}
		assert.Equal(t, want, f.Risks()["x"] >= SuspectRisk, "threat %v", threat)
	}
}

func TestRisk_FadesAfterTheWindow(t *testing.T) {
	f := newFixture(t)
	f.send(t, "x", 404, "/evil/a", "/evil/b", "/evil/c")
	require.Contains(t, f.Risks(), "x")

	f.clk.Advance(riskWindow + time.Second)
	assert.Empty(t, f.Risks())
	assert.Empty(t, f.risks.records, "nothing is kept once it no longer counts")
}

// TestRisk_SharedAddress checks that the few false alarms among thousands of
// requests from an office or a mobile network do not add up to an attack.
func TestRisk_SharedAddress(t *testing.T) {
	var tr tracker
	tr.records = make(map[string]*record)
	now := time.Now()
	for i := range 5000 {
		suspicious := i%500 == 0
		tr.add("office", uint64(i), suspicious, suspicious, now)
	}
	assert.Zero(t, tr.levels(now)["office"])

	for i := range 100 {
		tr.add("office", uint64(10_000+i), true, true, now)
	}
	assert.Greater(t, tr.levels(now)["office"], 0.9, "an attack from the same address still shows")
}

func TestTracker_IsBounded(t *testing.T) {
	tr := tracker{records: make(map[string]*record)}
	now := time.Now()
	for i := range maxRecords + 100 {
		tr.add(fmt.Sprint(i), 1, true, true, now)
	}
	assert.Len(t, tr.records, maxRecords)
	for i := range 100 {
		tr.add("last", uint64(i), true, true, now.Add(time.Duration(i)))
	}
	assert.Len(t, tr.records["last"].hits, maxHits)
}

func TestSubmit_ScoresEachShapeOnce(t *testing.T) {
	f := newFixture(t)
	f.send(t, "x", 200, "/orders/1", "/orders/2", "/orders/31337?page=4", "/orders/7?page=12",
		"/u/7f3c1c9e-8a55-4b0a-9f1e-2f5b1a0d9c11", "/u/0b9d1a77-1c2e-4f6a-8d3b-aa10bb20cc30")
	assert.LessOrEqual(t, f.model.runs.Load(), int64(4))
	f.send(t, "x", 200, "/orders/evil")
	assert.Equal(t, 1, f.seen.get(ResultSuspicious))
}

func TestSubmit_SkipsWellKnownDocuments(t *testing.T) {
	f := newFixture(t)
	f.Submit("x", inspect.Describe(http.MethodGet, "/.well-known/evil.json", ""), 404, signals.ThreatNone)
	f.send(t, "x", 404, "/.well-known/../evil", "/.well-known/x?q=evil")
	assert.Equal(t, 2, f.seen.get(ResultSuspicious), "only plain documents are skipped")
	assert.Equal(t, 2, f.seen.total())
}

// TestSubmit_OneIdentityCannotFillTheQueue checks that requests are dropped
// rather than waited for, and that everybody else is still scored.
func TestSubmit_OneIdentityCannotFillTheQueue(t *testing.T) {
	seen := &counter{}
	m := &fakeModel{blocked: make(chan struct{})}
	s := New(Options{Model: m, Threshold: 2, Observer: seen})
	defer s.Close()

	for i := range maxPending + 50 {
		s.Submit("flood", inspect.Describe(http.MethodGet, "/a"+strings.Repeat("b", i), ""), 200, signals.ThreatNone)
	}
	assert.Equal(t, 50, seen.get(ResultDropped))
	s.Submit("other", inspect.Describe(http.MethodGet, "/evil", ""), 404, signals.ThreatNone)
	close(m.blocked)
	require.Eventually(t, func() bool { return seen.total() == maxPending+51 }, 5*time.Second, time.Millisecond)
	assert.Equal(t, 1, seen.get(ResultSuspicious))
	assert.Eventually(t, func() bool {
		s.pendingMu.Lock()
		defer s.pendingMu.Unlock()
		return len(s.pending) == 0
	}, time.Second, time.Millisecond, "places in the queue are given back")
}

func TestErr_ReportsARepeatedFailure(t *testing.T) {
	f := newFixture(t)
	f.model.broken.Store(true)
	f.send(t, "x", 200, "/a", "/b")
	require.NoError(t, f.Err(), "a single failure is not an outage")
	f.send(t, "x", 200, "/c")
	require.ErrorContains(t, f.Err(), "broken")

	f.model.broken.Store(false)
	f.send(t, "x", 200, "/a")
	assert.NoError(t, f.Err(), "failures are not cached")
}

func TestShape(t *testing.T) {
	tests := []struct {
		name, a, b string
		same       bool
	}{
		{"numbers", "/orders/42?page=1", "/orders/7?page=300", true},
		{"uuids", "/u/7f3c1c9e-8a55-4b0a-9f1e-2f5b1a0d9c11", "/u/deadbee1-0000-1111-2222-3f3f3f3f3f3f", false},
		{"long hexadecimal ids", "/o/5f2b8c1a9d3e4f60", "/o/0a1b2c3d4e5f6071", true},
		{"words stay", "/shop", "/shell", false},
		{"words with digits stay", "/c99shell.php", "/report2026.php", false},
		{"hexadecimal words stay", "/facade/decade", "/decade/facade", false},
		{"payloads stay", "id=1' OR '1'='1", "id=1", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.same, shape(tt.a) == shape(tt.b), "%q %q", shape(tt.a), shape(tt.b))
		})
	}
}

func TestScoreCache_KeepsWhatIsUsed(t *testing.T) {
	var c scoreCache
	c.put(1, 0.5)
	for i := range uint64(3 * cacheSize) {
		c.put(i+10, 0)
		if i%1000 == 0 {
			_, ok := c.get(1)
			require.True(t, ok, "an entry in use survives")
		}
	}
	assert.LessOrEqual(t, len(c.young)+len(c.old), cacheSize)
	_, ok := c.get(11)
	assert.False(t, ok, "an unused one does not")
}

func BenchmarkSubmit(b *testing.B) {
	s := New(Options{Model: &fakeModel{}, Threshold: 2})
	defer s.Close()
	view := inspect.Describe(http.MethodGet, "/api/v1/orders/42?page=2&limit=50", "")
	b.ReportAllocs()
	for b.Loop() {
		s.Submit("203.0.113.9", view, http.StatusOK, signals.ThreatNone)
	}
}

func BenchmarkTracker_Levels(b *testing.B) {
	tr := tracker{records: make(map[string]*record)}
	now := time.Now()
	for i := range maxRecords {
		for j := range uint64(4) {
			tr.add(fmt.Sprint(i), j, true, true, now)
		}
	}
	for b.Loop() {
		tr.levels(now)
	}
}
