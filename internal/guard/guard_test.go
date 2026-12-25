package guard

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/nshekhawat/portcullis/internal/inspect"
	"github.com/nshekhawat/portcullis/internal/signals"
)

const attack = "/item?id=1%20union%20select%201,2"

// finding is one OnFinding call.
type finding struct {
	identity, rule string
	refused        bool
}

func newGuard(refuse func(string) bool) (*Guard, *[]finding) {
	var seen []finding
	return New(Options{
		Inspector: inspect.New(inspect.Options{}),
		Refuse:    refuse,
		OnFinding: func(identity string, f inspect.Finding, refused bool) {
			seen = append(seen, finding{identity, f.Rule, refused})
		},
	}), &seen
}

func TestInspect_RefusesOnlyWhenTold(t *testing.T) {
	g, seen := newGuard(func(identity string) bool { return identity == "attacker" })

	refused := g.Inspect("attacker", httptest.NewRequest(http.MethodGet, attack, nil))
	assert.True(t, refused.Refused)
	assert.Equal(t, signals.ThreatExploit, refused.Finish(http.StatusForbidden))

	exempt := g.Inspect("operator", httptest.NewRequest(http.MethodGet, attack, nil))
	assert.False(t, exempt.Refused)
	assert.Equal(t, signals.ThreatExploit, exempt.Finish(http.StatusOK), "an exempt request is still recorded")

	assert.Equal(t, []finding{{"attacker", "sqli_union", true}, {"operator", "sqli_union", false}}, *seen)
}

// TestInspect_SuspicionNeverRefuses checks that only blockable findings can
// refuse a request, whatever the policy says.
func TestInspect_SuspicionNeverRefuses(t *testing.T) {
	g, seen := newGuard(func(string) bool { return true })

	check := g.Inspect("x", httptest.NewRequest(http.MethodGet, "/item?id=12%27", nil))
	assert.False(t, check.Refused)
	assert.Equal(t, signals.ThreatSuspicious, check.Finish(http.StatusOK))
	assert.Equal(t, []finding{{"x", "sql_probe", false}}, *seen)

	assert.Equal(t, Check{}, g.Inspect("x", httptest.NewRequest(http.MethodGet, "/", nil)))
	assert.Len(t, *seen, 1, "an ordinary request is not a finding")
}

// TestFinish_ProbeNeedsAFailure checks that a page scanners look for is not held
// against the clients of a site that really has it.
func TestFinish_ProbeNeedsAFailure(t *testing.T) {
	g, _ := newGuard(nil)
	check := g.Inspect("x", httptest.NewRequest(http.MethodGet, "/wp-login.php", nil))

	assert.Equal(t, signals.ThreatNone, check.Finish(http.StatusOK))
	assert.Equal(t, signals.ThreatNone, check.Finish(0), "an unknown status is not a failure")
	assert.Equal(t, signals.ThreatProbe, check.Finish(http.StatusNotFound))
}

func TestDescribe_NeverRefuses(t *testing.T) {
	g, seen := newGuard(func(string) bool { return true })

	check := g.Describe("x", http.MethodGet, attack, "curl/8")
	assert.False(t, check.Refused)
	assert.Equal(t, signals.ThreatExploit, check.Finish(http.StatusOK))
	assert.Equal(t, []finding{{"x", "sqli_union", false}}, *seen)
}

func TestNilGuard(t *testing.T) {
	var g *Guard
	assert.Equal(t, Check{}, g.Inspect("x", httptest.NewRequest(http.MethodGet, attack, nil)))
	assert.Equal(t, Check{}, g.Describe("x", http.MethodGet, attack, ""))
}

// TestFinish_ScoresServedRequests checks what the background scorer gets to see:
// everything that was served, with its outcome, and nothing that was refused or
// is exempt.
func TestFinish_ScoresServedRequests(t *testing.T) {
	var scored []string
	g := New(Options{
		Inspector: inspect.New(inspect.Options{ExemptPaths: []string{"/webhooks/"}}),
		Refuse:    func(string) bool { return true },
		Score: func(identity string, view *inspect.View, status int, threat signals.Threat) {
			scored = append(scored, fmt.Sprintf("%s %s %d %d", identity, view.Path, status, threat))
		},
	})
	for target, status := range map[string]int{attack: 403, "/webhooks/x": 200} {
		check := g.Inspect("x", httptest.NewRequest(http.MethodGet, target, nil))
		check.Finish(status)
	}
	assert.Empty(t, scored)

	check := g.Inspect("x", httptest.NewRequest(http.MethodGet, "/wp-login.php", nil))
	check.Finish(http.StatusNotFound)
	check = g.Describe("y", http.MethodGet, "/a?b=c", "")
	check.Finish(0)
	assert.Equal(t, []string{
		fmt.Sprintf("x /wp-login.php 404 %d", signals.ThreatProbe), fmt.Sprintf("y /a 0 %d", signals.ThreatNone),
	}, scored)
}
