package main

import (
	"net/netip"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"github.com/nshekhawat/portcullis/internal/config"
)

// TestBuildJudge_UnknownNameFails checks that a name config validation would
// reject also fails here, naming the setting it came from.
func TestBuildJudge_UnknownNameFails(t *testing.T) {
	cfg := config.DefaultConfig()
	cfg.Judgment.Judge = "typesafe"
	cfg.Judgment.FallbackJudge = "openai"

	_, err := buildJudge(cfg, zap.NewNop())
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
