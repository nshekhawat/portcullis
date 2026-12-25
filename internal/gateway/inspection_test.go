package gateway

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nshekhawat/portcullis/internal/guard"
	"github.com/nshekhawat/portcullis/internal/inspect"
	"github.com/nshekhawat/portcullis/internal/signals"
)

// withGuard configures inspection that refuses payloads while enforce is true.
func withGuard(enforce *bool) func(*Config) {
	return func(cfg *Config) {
		cfg.Guard = guard.New(guard.Options{
			Inspector: inspect.New(inspect.Options{}),
			Refuse:    func(string) bool { return *enforce },
		})
	}
}

func post(target, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, target, strings.NewReader(body))
	r.RemoteAddr = "203.0.113.7:1234"
	r.Header.Set("Content-Type", "application/json")
	return r
}

// TestGateway_RefusesExploitPayloads is the inline half of the protection: an
// exploit payload never reaches the application while enforcement is on, and
// only while it is on.
func TestGateway_RefusesExploitPayloads(t *testing.T) {
	enforce := true
	f := newGatewayFixture(t, withGuard(&enforce))
	const payload = `{"username":"admin' OR 1=1--","password":"x"}`

	rec := httptest.NewRecorder()
	f.gw.Handler().ServeHTTP(rec, post("/login", payload))
	assert.Equal(t, http.StatusForbidden, rec.Code)
	assert.JSONEq(t, `{"error":"request refused"}`, rec.Body.String(), "the response must not explain which rule matched")
	assert.Zero(t, f.upstreamHits(), "a refused request must not reach the upstream")

	enforce = false // what an operator does with `portcullis admin mode shadow`
	rec = httptest.NewRecorder()
	f.gw.Handler().ServeHTTP(rec, post("/login", payload))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.EqualValues(t, 1, f.upstreamHits())

	seen := f.signals.all()
	require.Len(t, seen, 2)
	assert.Equal(t, signals.ThreatExploit, seen[0].Threat)
	assert.False(t, seen[0].Allowed)
	assert.Equal(t, http.StatusForbidden, seen[0].Status)
	assert.Equal(t, signals.ThreatExploit, seen[1].Threat, "shadow mode records what it would have refused")
	assert.True(t, seen[1].Allowed)
}

// TestGateway_InspectionKeepsTheBody checks that a body longer than the
// inspection limit arrives upstream complete.
func TestGateway_InspectionKeepsTheBody(t *testing.T) {
	received := make(chan string, 1)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		received <- string(body)
	}))
	defer upstream.Close()

	enforce := true
	f := newGatewayFixture(t, func(cfg *Config) {
		withGuard(&enforce)(cfg)
		cfg.Upstream = upstream.URL
		cfg.MaxBodyBytes = 1 << 20
	})

	body := `{"text":"` + strings.Repeat("hello ", 10_000) + `"}`
	rec := httptest.NewRecorder()
	f.gw.Handler().ServeHTTP(rec, post("/api/messages", body))
	assert.Equal(t, http.StatusOK, rec.Code)
	assert.Equal(t, body, <-received)
}

// TestGateway_DeniedRequestsAreNotInspected checks that a client over its limit
// cannot make the gateway spend time on inspection.
func TestGateway_DeniedRequestsAreNotInspected(t *testing.T) {
	enforce := true
	f := newGatewayFixture(t, withGuard(&enforce))
	for range 100 {
		f.gw.Handler().ServeHTTP(httptest.NewRecorder(), post("/", `{}`))
	}

	rec := httptest.NewRecorder()
	f.gw.Handler().ServeHTTP(rec, post("/?id=1%20union%20select%201", `{}`))
	require.Equal(t, http.StatusTooManyRequests, rec.Code)
	seen := f.signals.all()
	assert.Equal(t, signals.ThreatNone, seen[len(seen)-1].Threat)
}
