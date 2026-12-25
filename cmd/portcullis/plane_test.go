package main

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/nshekhawat/portcullis/internal/config"
	"github.com/nshekhawat/portcullis/internal/controller"
	"github.com/nshekhawat/portcullis/internal/policy"
)

// TestBuildJudge_UnknownNameFails checks that a name config validation would
// reject also fails here, naming the setting it came from.
func TestBuildJudge_UnknownNameFails(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Judgment.Judge = "typesafe"
	cfg.Judgment.FallbackJudge = "openai"

	_, err := buildJudge(cfg, nil, zap.NewNop())
	require.ErrorContains(t, err, "judgment.judge")
	_, err = buildFallbackJudge(cfg, zap.NewNop())
	require.ErrorContains(t, err, "judgment.fallback_judge")
}

// TestBuildFallbackJudge_EmptyIsNotAnError checks the non-regression case: no
// fallback configured at all remains a legitimate, silent no-op.
func TestBuildFallbackJudge_EmptyIsNotAnError(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Judgment.FallbackJudge = ""

	j, err := buildFallbackJudge(cfg, zap.NewNop())
	require.NoError(t, err)
	assert.Nil(t, j)
}

// TestBuildGuardrails_MalformedCIDRFailsStartup is the regression for L4: a
// guardrails.allowlist entry that looks like a CIDR but does not parse (a
// typo, such as a /33 or an out-of-range octet) used to be silently
// reinterpreted as an exact-identity match — a string that can never equal a
// real identity, so the entry became a permanent no-op with no error at
// startup. Since the allowlist is the "never escalated" list, a silent no-op
// there is worth failing loudly for.
func TestBuildGuardrails_MalformedCIDRFailsStartup(t *testing.T) {
	cfg := config.DefaultConfig().Judgment
	cfg.Guardrails.Allowlist = []string{"10.0.0.0/33"}

	_, err := buildGuardrails(cfg)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "10.0.0.0/33")
}

// TestBuildGuardrails_ValidEntries is the non-regression case: real CIDRs,
// bare addresses, and non-address identities (API keys, service names) all
// still work.
func TestBuildGuardrails_ValidEntries(t *testing.T) {
	cfg := config.DefaultConfig().Judgment
	cfg.Guardrails.Allowlist = []string{"10.0.0.0/8", "127.0.0.1", "service-account"}

	g, err := buildGuardrails(cfg)
	require.NoError(t, err)
	assert.Len(t, g.Allowlist, 2, "the CIDR and the bare address both become prefixes")
	assert.Contains(t, g.Allowlist, netip.MustParsePrefix("10.0.0.0/8"))
	assert.True(t, g.AllowlistIdentities["service-account"])
}

// TestBuildGuard_ExemptionsMatchTheGuardrails checks that inline refusals obey
// the same rules as every other escalation: only in enforce mode, never for an
// allowlisted identity (G1) or one an operator pinned to normal (G6).
func TestBuildGuard_ExemptionsMatchTheGuardrails(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Judgment.Guardrails.Allowlist = []string{"10.0.0.0/8", "partner-key"}
	guardrails, err := buildGuardrails(cfg.Judgment)
	require.NoError(t, err)

	tiers := policy.NewMemoryStore(nil)
	require.NoError(t, tiers.Set(t.Context(), "203.0.113.5", policy.TierEntry{
		Tier: policy.TierNormal, Until: time.Now().Add(time.Hour), Source: "manual",
	}))
	require.NoError(t, tiers.Set(t.Context(), "203.0.113.6", policy.TierEntry{
		Tier: policy.TierWatch, Until: time.Now().Add(time.Hour), Source: "judge:rules",
	}))
	ctrl := controller.New(controller.Options{Mode: controller.ModeEnforce})
	g := buildGuard(cfg, ctrl, &guardrails, tiers, nil, zap.NewNop())

	refused := func(identity string) bool {
		return g.Inspect(identity, httptest.NewRequest(http.MethodGet, "/.env", nil)).Refused
	}
	assert.True(t, refused("203.0.113.4"))
	assert.True(t, refused("203.0.113.6"), "a judged tier is not an exemption")
	assert.False(t, refused("10.1.2.3"), "allowlisted range")
	assert.False(t, refused("partner-key"), "allowlisted identity")
	assert.False(t, refused("203.0.113.5"), "pinned to normal by an operator")

	require.NoError(t, ctrl.SetMode(controller.ModeShadow))
	assert.False(t, refused("203.0.113.4"), "shadow mode never refuses")

	cfg.Inspection.Enabled = false
	assert.Nil(t, buildGuard(cfg, ctrl, &guardrails, tiers, nil, zap.NewNop()))
}
