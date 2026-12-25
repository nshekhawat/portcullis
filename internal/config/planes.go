package config

import (
	"fmt"
	"strings"
	"time"

	"github.com/spf13/viper"

	"github.com/nshekhawat/portcullis/internal/inspect"
	"github.com/nshekhawat/portcullis/internal/judge"
	"github.com/nshekhawat/portcullis/internal/model"
	"github.com/nshekhawat/portcullis/internal/policy"
)

// Judgment modes.
const (
	ModeOff     = "off"
	ModeShadow  = "shadow"
	ModeEnforce = "enforce"
)

// Judge implementations.
const (
	JudgeONNX  = "onnx"
	JudgeRules = "rules"
	JudgeMock  = "mock"
)

// removedJudges are the remote judges dropped in 2.0.0. They are still
// recognized by name so an upgraded deployment gets told what to do instead of
// a bare "invalid judge".
var removedJudges = map[string]bool{"typesafe": true, "systemone": true, "openai": true}

// removedJudgmentKeys are the judgment settings dropped with those judges. They
// are ignored, and reported as deprecated so the operator can delete them.
var removedJudgmentKeys = []string{"judgment.typesafe", "judgment.systemone", "judgment.openai", "judgment.budget"}

// InspectionConfig configures the inspection of single requests. Whether an
// exploit payload is refused or only recorded follows judgment.mode.
type InspectionConfig struct {
	Enabled bool `mapstructure:"enabled"`
	// MaxBodyBytes caps how much of a textual body is inspected. Negative
	// disables body inspection.
	MaxBodyBytes int `mapstructure:"max_body_bytes"`
	// ExemptPaths are path prefixes that are never inspected.
	ExemptPaths []string `mapstructure:"exempt_paths"`
}

// SignalsConfig configures the observation pipeline.
type SignalsConfig struct {
	Enabled                 bool          `mapstructure:"enabled"`
	Buffer                  int           `mapstructure:"buffer"`
	Window                  time.Duration `mapstructure:"window"`
	MaxIdentities           int           `mapstructure:"max_identities"`
	SampledPathsPerIdentity int           `mapstructure:"sampled_paths_per_identity"`
	AggregatePrefixes       bool          `mapstructure:"aggregate_prefixes"`
}

// DetectionConfig configures the detection plane.
type DetectionConfig struct {
	Interval     time.Duration      `mapstructure:"interval"`
	MaxSuspects  int                `mapstructure:"max_suspects"`
	MinScore     float64            `mapstructure:"min_score"`
	MinRequests  int                `mapstructure:"min_requests"`
	HardEvidence HardEvidenceConfig `mapstructure:"hard_evidence"`
}

// HardEvidenceConfig configures the deterministic evidence rules.
type HardEvidenceConfig struct {
	RPSCeiling       float64 `mapstructure:"rps_ceiling"`
	AuthFailRatio    float64 `mapstructure:"auth_fail_ratio"`
	ExploitRequests  int     `mapstructure:"exploit_requests"`
	ScannerPathsFile string  `mapstructure:"scanner_paths_file"`
}

// JudgmentConfig configures the judgment plane.
type JudgmentConfig struct {
	Mode           string                       `mapstructure:"mode"`
	Judge          string                       `mapstructure:"judge"`
	FallbackJudge  string                       `mapstructure:"fallback_judge"`
	Timeout        time.Duration                `mapstructure:"timeout"`
	CircuitBreaker CircuitBreakerConfig         `mapstructure:"circuit_breaker"`
	Model          ModelConfig                  `mapstructure:"model"`
	Policy         map[string][]PolicyRule      `mapstructure:"policy"`
	MinConfidence  float64                      `mapstructure:"min_confidence_to_act"`
	Tiers          map[string]policy.TierConfig `mapstructure:"tiers"`
	Guardrails     GuardrailsConfig             `mapstructure:"guardrails"`
	Audit          AuditConfig                  `mapstructure:"audit"`
}

// ModelConfig configures the local request classifier.
type ModelConfig struct {
	// Dir holds the model files. Empty means a directory in the user's cache.
	Dir string `mapstructure:"dir"`
	// Precision selects the encoder: "default" or "int8".
	Precision string `mapstructure:"precision"`
	// Library is the path of the ONNX Runtime library. Empty means the one in
	// Dir, or else the one the system finds.
	Library string `mapstructure:"library"`
	// AutoPull downloads missing files at startup instead of refusing to start.
	AutoPull bool `mapstructure:"auto_pull"`
	// Source is a directory URL that replaces the default download addresses.
	Source string `mapstructure:"source"`
	// Workers is how many requests are scored at once, and so how many CPU
	// cores the model may use.
	Workers int `mapstructure:"workers"`
	// Threshold is the score from which a request counts as suspicious.
	Threshold float64 `mapstructure:"threshold"`
}

// CircuitBreakerConfig configures the in-house breaker.
type CircuitBreakerConfig struct {
	Failures int           `mapstructure:"failures"`
	OpenFor  time.Duration `mapstructure:"open_for"`
}

// PolicyRule maps a label and confidence floor onto a tier.
type PolicyRule struct {
	MinConfidence float64 `mapstructure:"min_confidence"`
	Tier          string  `mapstructure:"tier"`
}

// GuardrailsConfig holds the code-level limits the model cannot override.
type GuardrailsConfig struct {
	Allowlist                 []string      `mapstructure:"allowlist"`
	BlockMinConfidence        float64       `mapstructure:"block_min_confidence"`
	BlockRequiresHardEvidence bool          `mapstructure:"block_requires_hard_evidence"`
	MaxNewBlocksPerCycle      int           `mapstructure:"max_new_blocks_per_cycle"`
	MaxNonNormalFraction      float64       `mapstructure:"max_non_normal_fraction"`
	MaxTTL                    time.Duration `mapstructure:"max_ttl"`
}

// AuditConfig configures the decision audit trail.
type AuditConfig struct {
	RingSize int  `mapstructure:"ring_size"`
	Log      bool `mapstructure:"log"`
}

// DefaultInspectionConfig returns the default inspection settings.
func DefaultInspectionConfig() InspectionConfig {
	return InspectionConfig{Enabled: true, MaxBodyBytes: inspect.DefaultMaxBodyBytes}
}

// DefaultSignalsConfig returns the default observation settings.
func DefaultSignalsConfig() SignalsConfig {
	return SignalsConfig{
		Enabled:                 true,
		Buffer:                  65536,
		Window:                  60 * time.Second,
		MaxIdentities:           200_000,
		SampledPathsPerIdentity: 8,
		AggregatePrefixes:       true,
	}
}

// DefaultDetectionConfig returns the default detection settings.
func DefaultDetectionConfig() DetectionConfig {
	return DetectionConfig{
		Interval:    10 * time.Second,
		MaxSuspects: 25,
		MinScore:    3.0,
		MinRequests: 20,
		HardEvidence: HardEvidenceConfig{
			RPSCeiling:      50,
			AuthFailRatio:   0.8,
			ExploitRequests: 3,
		},
	}
}

// DefaultJudgmentConfig returns the default judgment settings.
func DefaultJudgmentConfig() JudgmentConfig {
	return JudgmentConfig{
		Mode:           ModeShadow,
		Judge:          JudgeONNX,
		FallbackJudge:  JudgeRules,
		Timeout:        2 * time.Second,
		CircuitBreaker: CircuitBreakerConfig{Failures: 3, OpenFor: 30 * time.Second},
		Model:          ModelConfig{Precision: model.PrecisionDefault, Workers: 1, Threshold: 2},
		Policy:         defaultPolicy(),
		MinConfidence:  0.6,
		Tiers: map[string]policy.TierConfig{
			"watch":    {Multiplier: 1.0, TTL: 10 * time.Minute},
			"throttle": {Multiplier: 0.25, TTL: 15 * time.Minute},
			"strict":   {Multiplier: 0.05, TTL: 30 * time.Minute},
			"block":    {Multiplier: 0.0, TTL: 60 * time.Minute, Status: 429},
		},
		Guardrails: GuardrailsConfig{
			Allowlist:                 []string{"127.0.0.1/32"},
			BlockMinConfidence:        0.9,
			BlockRequiresHardEvidence: true,
			MaxNewBlocksPerCycle:      5,
			MaxNonNormalFraction:      0.02,
			MaxTTL:                    24 * time.Hour,
		},
		Audit: AuditConfig{RingSize: 2000, Log: true},
	}
}

// defaultPolicy returns the shipped label-to-tier matrix.
func defaultPolicy() map[string][]PolicyRule {
	return map[string][]PolicyRule{
		string(judge.LabelLegitimateBurst):   {{MinConfidence: 0.0, Tier: "normal"}},
		string(judge.LabelBenignCrawler):     {{MinConfidence: 0.0, Tier: "normal"}},
		string(judge.LabelMisbehavingClient): {{MinConfidence: 0.75, Tier: "throttle"}, {MinConfidence: 0.0, Tier: "watch"}},
		string(judge.LabelScraper):           {{MinConfidence: 0.8, Tier: "throttle"}, {MinConfidence: 0.6, Tier: "watch"}},
		//nolint:gosec // label names, not secrets
		string(judge.LabelCredentialStuffing):   {{MinConfidence: 0.85, Tier: "strict"}, {MinConfidence: 0.6, Tier: "throttle"}},
		string(judge.LabelVulnerabilityScanner): {{MinConfidence: 0.85, Tier: "block"}, {MinConfidence: 0.6, Tier: "strict"}},
		string(judge.LabelAPIEnumeration):       {{MinConfidence: 0.8, Tier: "strict"}, {MinConfidence: 0.6, Tier: "throttle"}},
		string(judge.LabelL7Flood):              {{MinConfidence: 0.8, Tier: "block"}, {MinConfidence: 0.6, Tier: "strict"}},
	}
}

// setPlaneDefaults registers the signals, detection and judgment defaults.
func setPlaneDefaults(v *viper.Viper) {
	inspection := DefaultInspectionConfig()
	v.SetDefault("inspection.enabled", inspection.Enabled)
	v.SetDefault("inspection.max_body_bytes", inspection.MaxBodyBytes)
	v.SetDefault("inspection.exempt_paths", inspection.ExemptPaths)

	signals := DefaultSignalsConfig()
	v.SetDefault("signals.enabled", signals.Enabled)
	v.SetDefault("signals.buffer", signals.Buffer)
	v.SetDefault("signals.window", signals.Window.String())
	v.SetDefault("signals.max_identities", signals.MaxIdentities)
	v.SetDefault("signals.sampled_paths_per_identity", signals.SampledPathsPerIdentity)
	v.SetDefault("signals.aggregate_prefixes", signals.AggregatePrefixes)

	detection := DefaultDetectionConfig()
	v.SetDefault("detection.interval", detection.Interval.String())
	v.SetDefault("detection.max_suspects", detection.MaxSuspects)
	v.SetDefault("detection.min_score", detection.MinScore)
	v.SetDefault("detection.min_requests", detection.MinRequests)
	v.SetDefault("detection.hard_evidence.rps_ceiling", detection.HardEvidence.RPSCeiling)
	v.SetDefault("detection.hard_evidence.auth_fail_ratio", detection.HardEvidence.AuthFailRatio)
	v.SetDefault("detection.hard_evidence.exploit_requests", detection.HardEvidence.ExploitRequests)

	judgment := DefaultJudgmentConfig()
	v.SetDefault("judgment.mode", judgment.Mode)
	v.SetDefault("judgment.judge", judgment.Judge)
	v.SetDefault("judgment.fallback_judge", judgment.FallbackJudge)
	v.SetDefault("judgment.timeout", judgment.Timeout.String())
	v.SetDefault("judgment.circuit_breaker.failures", judgment.CircuitBreaker.Failures)
	v.SetDefault("judgment.circuit_breaker.open_for", judgment.CircuitBreaker.OpenFor.String())
	v.SetDefault("judgment.model.dir", judgment.Model.Dir)
	v.SetDefault("judgment.model.precision", judgment.Model.Precision)
	v.SetDefault("judgment.model.library", judgment.Model.Library)
	v.SetDefault("judgment.model.auto_pull", judgment.Model.AutoPull)
	v.SetDefault("judgment.model.source", judgment.Model.Source)
	v.SetDefault("judgment.model.workers", judgment.Model.Workers)
	v.SetDefault("judgment.model.threshold", judgment.Model.Threshold)
	v.SetDefault("judgment.min_confidence_to_act", judgment.MinConfidence)
	v.SetDefault("judgment.guardrails.allowlist", judgment.Guardrails.Allowlist)
	v.SetDefault("judgment.guardrails.block_min_confidence", judgment.Guardrails.BlockMinConfidence)
	v.SetDefault("judgment.guardrails.block_requires_hard_evidence", judgment.Guardrails.BlockRequiresHardEvidence)
	v.SetDefault("judgment.guardrails.max_new_blocks_per_cycle", judgment.Guardrails.MaxNewBlocksPerCycle)
	v.SetDefault("judgment.guardrails.max_non_normal_fraction", judgment.Guardrails.MaxNonNormalFraction)
	v.SetDefault("judgment.guardrails.max_ttl", judgment.Guardrails.MaxTTL.String())
	v.SetDefault("judgment.audit.ring_size", judgment.Audit.RingSize)
	v.SetDefault("judgment.audit.log", judgment.Audit.Log)
}

// normalizePlanes fills in plane defaults that viper may have left zero-valued
// when the caller supplied a partial map (notably for tiers and policy).
func (c *Config) normalizePlanes() {
	def := DefaultJudgmentConfig()

	if c.Signals.Buffer == 0 {
		c.Signals = DefaultSignalsConfig()
	}
	if c.Detection.MaxSuspects == 0 {
		c.Detection = DefaultDetectionConfig()
	}
	if c.Judgment.Tiers == nil {
		c.Judgment.Tiers = def.Tiers
	}
	if c.Judgment.Policy == nil {
		c.Judgment.Policy = def.Policy
	}
	if c.Judgment.Guardrails.MaxTTL == 0 {
		c.Judgment.Guardrails.MaxTTL = def.Guardrails.MaxTTL
	}
	if c.Judgment.Audit.RingSize == 0 {
		c.Judgment.Audit = def.Audit
	}
	if c.Judgment.Timeout == 0 {
		c.Judgment.Timeout = def.Timeout
	}
	if c.Judgment.Model.Precision == "" {
		c.Judgment.Model.Precision = def.Model.Precision
	}
	if c.Judgment.CircuitBreaker.Failures == 0 {
		c.Judgment.CircuitBreaker = def.CircuitBreaker
	}
}

// TierConfigs converts the configured tiers into policy tier configs.
func (j *JudgmentConfig) TierConfigs() (map[policy.Tier]policy.TierConfig, error) {
	out := make(map[policy.Tier]policy.TierConfig, len(j.Tiers))
	for name, cfg := range j.Tiers {
		tier, err := policy.ParseTier(name)
		if err != nil {
			return nil, err
		}
		out[tier] = cfg
	}
	return out, nil
}

// PolicyFor returns the tier proposed for a label at a confidence, or
// policy.TierNormal when the label is unknown or the confidence is below every
// configured floor.
func (j *JudgmentConfig) PolicyFor(label judge.Label, confidence float64) (policy.Tier, bool) {
	rules, ok := j.Policy[strings.ToLower(string(label))]
	if !ok {
		return policy.TierNormal, false
	}
	for _, rule := range rules {
		if confidence >= rule.MinConfidence {
			tier, err := policy.ParseTier(rule.Tier)
			if err != nil {
				return policy.TierNormal, false
			}
			return tier, true
		}
	}
	return policy.TierNormal, false
}

// validatePlanes validates the signals, detection and judgment sections.
func (c *Config) validatePlanes() error {
	for _, prefix := range c.Inspection.ExemptPaths {
		if !strings.HasPrefix(prefix, "/") {
			return fmt.Errorf("inspection exempt_paths: %q must start with /", prefix)
		}
	}

	if c.Signals.Buffer < 1 {
		return fmt.Errorf("signals buffer must be at least 1")
	}
	if c.Signals.Window <= 0 {
		return fmt.Errorf("signals window must be positive")
	}
	if c.Signals.MaxIdentities < 1 {
		return fmt.Errorf("signals max_identities must be at least 1")
	}
	if c.Signals.SampledPathsPerIdentity < 1 {
		return fmt.Errorf("signals sampled_paths_per_identity must be at least 1")
	}

	if c.Detection.Interval <= 0 {
		return fmt.Errorf("detection interval must be positive")
	}
	if c.Detection.MaxSuspects < 1 {
		return fmt.Errorf("detection max_suspects must be at least 1")
	}
	if c.Detection.MinScore < 0 {
		return fmt.Errorf("detection min_score must not be negative")
	}
	if c.Detection.MinRequests < 0 {
		return fmt.Errorf("detection min_requests must not be negative")
	}
	if c.Detection.HardEvidence.RPSCeiling <= 0 {
		return fmt.Errorf("detection hard_evidence.rps_ceiling must be positive")
	}
	if r := c.Detection.HardEvidence.AuthFailRatio; r <= 0 || r > 1 {
		return fmt.Errorf("detection hard_evidence.auth_fail_ratio must be in (0, 1]")
	}
	if c.Detection.HardEvidence.ExploitRequests < 1 {
		return fmt.Errorf("detection hard_evidence.exploit_requests must be at least 1")
	}

	switch c.Judgment.Mode {
	case ModeOff, ModeShadow, ModeEnforce:
	default:
		return fmt.Errorf("invalid judgment mode %q (want %q, %q or %q)",
			c.Judgment.Mode, ModeOff, ModeShadow, ModeEnforce)
	}
	if err := validateJudgeName("judgment.judge", c.Judgment.Judge, false); err != nil {
		return err
	}
	if err := validateJudgeName("judgment.fallback_judge", c.Judgment.FallbackJudge, true); err != nil {
		return err
	}
	if c.Judgment.Timeout <= 0 {
		return fmt.Errorf("judgment timeout must be positive")
	}
	if c.Judgment.CircuitBreaker.Failures < 1 {
		return fmt.Errorf("judgment circuit_breaker.failures must be at least 1")
	}
	if c.Judgment.CircuitBreaker.OpenFor <= 0 {
		return fmt.Errorf("judgment circuit_breaker.open_for must be positive")
	}
	if c.Judgment.FallbackJudge == JudgeONNX {
		return fmt.Errorf("judgment.fallback_judge cannot be %q: a fallback stands in for it, use %q", JudgeONNX, JudgeRules)
	}
	if c.Judgment.Judge == JudgeONNX && !c.Inspection.Enabled {
		return fmt.Errorf("judgment.judge %q needs inspection.enabled: it scores the requests that inspection reads", JudgeONNX)
	}
	if !model.ValidPrecision(c.Judgment.Model.Precision) {
		return fmt.Errorf("judgment model.precision %q must be %q or %q",
			c.Judgment.Model.Precision, model.PrecisionDefault, model.PrecisionInt8)
	}
	if c.Judgment.Model.Workers < 1 {
		return fmt.Errorf("judgment model.workers must be at least 1")
	}
	if r := c.Judgment.MinConfidence; r < 0 || r > 1 {
		return fmt.Errorf("judgment min_confidence_to_act must be in [0, 1]")
	}

	if len(c.Judgment.Tiers) == 0 {
		return fmt.Errorf("judgment tiers must not be empty")
	}
	for name, tier := range c.Judgment.Tiers {
		if _, err := policy.ParseTier(name); err != nil {
			return fmt.Errorf("judgment tiers: %w", err)
		}
		if tier.Multiplier < 0 || tier.Multiplier > 1 {
			return fmt.Errorf("judgment tiers.%s multiplier must be in [0, 1]", name)
		}
		if tier.TTL <= 0 {
			return fmt.Errorf("judgment tiers.%s ttl must be positive", name)
		}
	}

	for label, rules := range c.Judgment.Policy {
		if _, err := judge.ParseLabel(label); err != nil {
			return fmt.Errorf("judgment policy: %w", err)
		}
		if len(rules) == 0 {
			return fmt.Errorf("judgment policy.%s must have at least one rule", label)
		}
		for i, rule := range rules {
			if rule.MinConfidence < 0 || rule.MinConfidence > 1 {
				return fmt.Errorf("judgment policy.%s[%d] min_confidence must be in [0, 1]", label, i)
			}
			if _, err := policy.ParseTier(rule.Tier); err != nil {
				return fmt.Errorf("judgment policy.%s[%d]: %w", label, i, err)
			}
			// PolicyFor (below) returns the first rule a verdict's confidence
			// clears, so the list must already be highest-confidence first, as
			// spec §5.1 documents it. An ascending list would make every
			// high-confidence verdict match the loosest rule first and never
			// reach the stricter one behind it — silent under-enforcement on a
			// plausible typo, for a config that governs enforcement severity.
			if i > 0 && rule.MinConfidence > rules[i-1].MinConfidence {
				return fmt.Errorf(
					"judgment policy.%s must be in descending order of min_confidence (rule %d, %.2f, follows rule %d, %.2f)",
					label, i, rule.MinConfidence, i-1, rules[i-1].MinConfidence)
			}
		}
	}

	g := c.Judgment.Guardrails
	if g.BlockMinConfidence < 0 || g.BlockMinConfidence > 1 {
		return fmt.Errorf("judgment guardrails.block_min_confidence must be in [0, 1]")
	}
	if g.MaxNewBlocksPerCycle < 0 {
		return fmt.Errorf("judgment guardrails.max_new_blocks_per_cycle must not be negative")
	}
	if g.MaxNonNormalFraction < 0 || g.MaxNonNormalFraction > 1 {
		return fmt.Errorf("judgment guardrails.max_non_normal_fraction must be in [0, 1]")
	}
	if g.MaxTTL <= 0 {
		return fmt.Errorf("judgment guardrails.max_ttl must be positive")
	}

	if c.Judgment.Audit.RingSize < 1 {
		return fmt.Errorf("judgment audit.ring_size must be at least 1")
	}

	return nil
}

// validateJudgeName checks a configured judge name. allowEmpty permits the
// fallback being disabled.
func validateJudgeName(field, name string, allowEmpty bool) error {
	if name == "" {
		if allowEmpty {
			return nil
		}
		return fmt.Errorf("%s is required", field)
	}
	switch name {
	case JudgeONNX, JudgeRules, JudgeMock:
		return nil
	}
	if removedJudges[name] {
		return fmt.Errorf("%s %q was removed in 2.0.0: remote judges are gone, use %q (the local model) or %q",
			field, name, JudgeONNX, JudgeRules)
	}
	return fmt.Errorf("invalid %s %q (want %q, %q or %q)", field, name, JudgeONNX, JudgeRules, JudgeMock)
}
