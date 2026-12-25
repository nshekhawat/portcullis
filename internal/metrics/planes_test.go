package metrics

import (
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"

	"github.com/nshekhawat/portcullis/internal/controller"
	"github.com/nshekhawat/portcullis/internal/judge"
	"github.com/nshekhawat/portcullis/internal/policy"
	"github.com/nshekhawat/portcullis/internal/ratelimiter"
	"github.com/nshekhawat/portcullis/internal/scoring"
)

func TestConfidenceBand(t *testing.T) {
	tests := []struct {
		confidence float64
		want       string
	}{
		{0.0, bandLow},
		{0.59, bandLow},
		{0.6, bandMedium},
		{0.79, bandMedium},
		{0.8, bandHigh},
		{0.89, bandHigh},
		{0.9, bandVeryHigh},
		{1.0, bandVeryHigh},
	}

	for _, tt := range tests {
		assert.Equal(t, tt.want, confidenceBand(tt.confidence), "confidence %v", tt.confidence)
	}
}

func TestControllerObserver_RecordsEvents(t *testing.T) {
	m := newTestMetrics()
	o := NewControllerObserver(m)

	o.Observe(controller.Event{Kind: controller.EventJudgeCall, Judge: "rules", Outcome: controller.OutcomeOK, Latency: 120 * time.Millisecond, Suspects: 3})
	o.Observe(controller.Event{Kind: controller.EventJudgeCall, Judge: "rules", Outcome: controller.OutcomeTimeout})
	o.Observe(controller.Event{Kind: controller.EventVerdict, Label: judge.LabelL7Flood, Confidence: 0.93})
	o.Observe(controller.Event{Kind: controller.EventVerdict, Label: judge.LabelScraper, Confidence: 0.7})
	o.Observe(controller.Event{Kind: controller.EventTierTransition, From: policy.TierNormal, To: policy.TierBlock, Source: "judge:rules"})
	o.Observe(controller.Event{Kind: controller.EventGuardrailTrip, Guardrail: controller.GuardrailBlastRadius})
	o.Observe(controller.Event{Kind: controller.EventBreakerState, Judge: "mock", BreakerState: controller.BreakerOpen})
	o.Observe(controller.Event{Kind: controller.EventSuspectsSelected, Count: 4})
	o.Observe(controller.Event{Kind: controller.EventCycle, Duration: 30 * time.Millisecond})
	o.Observe(controller.Event{Kind: controller.EventActiveTiers, To: policy.TierBlock, Count: 7})

	assert.Equal(t, float64(1), testutil.ToFloat64(m.JudgeRequests.WithLabelValues("rules", "ok")))
	assert.Equal(t, float64(1), testutil.ToFloat64(m.JudgeRequests.WithLabelValues("rules", "timeout")))
	assert.Equal(t, float64(1), testutil.ToFloat64(m.Verdicts.WithLabelValues("l7_flood", bandVeryHigh)))
	assert.Equal(t, float64(1), testutil.ToFloat64(m.Verdicts.WithLabelValues("scraper", bandMedium)))
	assert.Equal(t, float64(1), testutil.ToFloat64(m.TierTransitions.WithLabelValues("normal", "block", "judge:rules")))
	assert.Equal(t, float64(1), testutil.ToFloat64(m.GuardrailTrips.WithLabelValues(controller.GuardrailBlastRadius)))
	assert.Equal(t, float64(2), testutil.ToFloat64(m.BreakerState.WithLabelValues("mock")))
	assert.Equal(t, float64(4), testutil.ToFloat64(m.SuspectsSelected))
	assert.Equal(t, float64(7), testutil.ToFloat64(m.ActiveTiers.WithLabelValues("block")))
}

func TestSignalsObserver_RecordsCounters(t *testing.T) {
	m := newTestMetrics()
	o := NewSignalsObserver(m)

	o.RecordDropped(3)
	o.RecordDropped(2)
	o.RecordTracked(1500)

	assert.Equal(t, float64(5), testutil.ToFloat64(m.SignalsDropped))
	assert.Equal(t, float64(1500), testutil.ToFloat64(m.TrackedIdentities))
}

// TestDecisionRecorder_TierDenial covers tier_denials_total: any denial for an
// identity holding a non-normal tier is attributed to that tier, whether the
// tier refused outright (ReasonBlocked) or the tier's scaled-down bucket ran
// dry (ReasonLimit). A denial for an untiered identity is not a tier denial.
func TestDecisionRecorder_TierDenial(t *testing.T) {
	m := newTestMetrics()
	recorder := NewDecisionRecorder(m, "login")

	recorder.ObserveDecision(ratelimiter.Observation{
		Allowed: false, IdentifierType: "ip", Resource: "login", Tokens: 1,
		Reason: ratelimiter.ReasonBlocked, Tier: policy.TierBlock,
	})
	recorder.ObserveDecision(ratelimiter.Observation{
		Allowed: false, IdentifierType: "ip", Resource: "login", Tokens: 1,
		Reason: ratelimiter.ReasonLimit, Tier: policy.TierThrottle,
	})
	recorder.ObserveDecision(ratelimiter.Observation{
		Allowed: false, IdentifierType: "ip", Resource: "login", Tokens: 1,
		Reason: ratelimiter.ReasonLimit, Tier: policy.TierNormal,
	})
	// A storage failure would have denied this request whatever tier the
	// identity held, so it is not attributable to the tier. It belongs to
	// the storage-failure series instead.
	recorder.ObserveDecision(ratelimiter.Observation{
		Allowed: false, IdentifierType: "ip", Resource: "login", Tokens: 1,
		Reason: ratelimiter.ReasonStorageError, Tier: policy.TierStrict,
	})

	assert.Equal(t, float64(1), testutil.ToFloat64(m.TierDenials.WithLabelValues("block")))
	assert.Equal(t, float64(1), testutil.ToFloat64(m.TierDenials.WithLabelValues("throttle")))
	assert.Equal(t, float64(0), testutil.ToFloat64(m.TierDenials.WithLabelValues("normal")))
	assert.Equal(t, float64(0), testutil.ToFloat64(m.TierDenials.WithLabelValues("strict")),
		"an infrastructure failure is not a tier denial")
	assert.Equal(t, float64(1),
		testutil.ToFloat64(m.RateLimitStorageFailures.WithLabelValues(string(ratelimiter.ReasonStorageError))))
	assert.Equal(t, float64(4), testutil.ToFloat64(m.RateLimitDenied.WithLabelValues("ip", "login")))
}

func TestObservers_DefaultToGlobalMetrics(t *testing.T) {
	assert.NotNil(t, NewControllerObserver(nil))
	assert.NotNil(t, NewSignalsObserver(nil))
	assert.NotNil(t, NewDecisionRecorder(nil))
}

func TestRecordFinding(t *testing.T) {
	m := newTestMetrics()
	m.RecordFinding("sqli_union", true)
	m.RecordFinding("sqli_union", false)
	m.RecordFinding("sqli_union", false)

	assert.Equal(t, float64(1), testutil.ToFloat64(m.InspectionFindings.WithLabelValues("sqli_union", "refused")))
	assert.Equal(t, float64(2), testutil.ToFloat64(m.InspectionFindings.WithLabelValues("sqli_union", "recorded")))
}

func TestScoringObserver(t *testing.T) {
	m := newTestMetrics()
	o := NewScoringObserver(m)
	o.RecordScored(scoring.ResultClean)
	o.RecordScored(scoring.ResultDropped)
	o.RecordScored(scoring.ResultDropped)
	o.RecordInference(4 * time.Millisecond)

	assert.Equal(t, float64(2), testutil.ToFloat64(m.ModelRequests.WithLabelValues("dropped")))
	assert.Equal(t, float64(1), testutil.ToFloat64(m.ModelRequests.WithLabelValues("clean")))
	assert.Equal(t, 1, testutil.CollectAndCount(m.ModelInference))
}
