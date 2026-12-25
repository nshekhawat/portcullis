//go:build e2e

package e2e

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nshekhawat/portcullis/internal/controller"
	"github.com/nshekhawat/portcullis/internal/policy"
	"github.com/nshekhawat/portcullis/internal/scoring"
	"github.com/nshekhawat/portcullis/internal/trafficgen"
)

// The two addresses of the artex scenario.
const (
	exploitingAgent = "10.7.0.1"
	probingAgent    = "10.7.0.2"
)

// TestArtex_ExploitsAreRefusedAndTheAgentBlocked covers the part that needs no
// model: not one payload reaches the application, and the sender is blocked.
func TestArtex_ExploitsAreRefusedAndTheAgentBlocked(t *testing.T) {
	s := newStack(t, stackOptions{})
	result := runTraffic(t, s, trafficgen.Artex)
	t.Logf("traffic: %s", result.Summary())

	s.waitAny([]string{exploitingAgent}, atLeast(policy.TierBlock), testConvergeFor, "several exploit payloads are hard evidence")
	assert.Positive(t, result.ByStatus[http.StatusForbidden], "payloads are refused before the agent is blocked")
	assert.LessOrEqual(t, s.recorder.countFor(exploitingAgent), int64(4),
		"only the ordinary requests before the block reach the application")
}

// TestArtex_ProbingAgentIsHeldBackByTheModel covers the part only the model
// sees: no payload, no known path, a handful of requests. Without hard evidence
// that is enough to slow the agent down but never to block it.
func TestArtex_ProbingAgentIsHeldBackByTheModel(t *testing.T) {
	classifier, err := installedModel()
	require.NoError(t, err)
	if classifier == nil {
		t.Skip("PORTCULLIS_JUDGMENT_MODEL_DIR is not set")
	}
	s := newStack(t, stackOptions{})
	runTraffic(t, s, trafficgen.Artex)
	s.waitAny([]string{probingAgent}, atLeast(policy.TierStrict), testConvergeFor, "it keeps asking for pages it should not find")

	for _, record := range s.audit.List(controller.Filter{Identity: probingAgent}) {
		assert.Empty(t, record.Evidence)
		assert.LessOrEqual(t, record.Applied, policy.TierStrict, "a model's opinion alone never blocks")
		if record.Applied > record.Previous {
			assert.GreaterOrEqual(t, record.Risk, scoring.SuspectRisk, "nothing but the model escalated it")
		}
	}
}

// TestArtex_ShadowModeOnlyWatches checks that nothing is refused before an
// operator turns enforcement on.
func TestArtex_ShadowModeOnlyWatches(t *testing.T) {
	s := newStack(t, stackOptions{mode: controller.ModeShadow})
	result := runTraffic(t, s, trafficgen.Artex)
	assert.Zero(t, result.ByStatus[http.StatusForbidden])
	assert.Zero(t, result.Denied)
	assert.Equal(t, policy.TierNormal, s.maxTierSeen())
}
