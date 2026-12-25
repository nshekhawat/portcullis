package onnx

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nshekhawat/portcullis/internal/detect"
	"github.com/nshekhawat/portcullis/internal/judge"
)

func TestJudge_TakesTheMoreCertainVerdict(t *testing.T) {
	tests := []struct {
		name     string
		risk     float64
		evidence []string
		label    judge.Label
		conf     float64
	}{
		{"nothing", 0, nil, judge.LabelLegitimateBurst, 0.5},
		{"a little risk", 0.4, nil, judge.LabelLegitimateBurst, 0.5},
		{"risk alone", 0.74, nil, judge.LabelVulnerabilityScanner, 0.74},
		{"rules are more certain", 0.8, []string{detect.EvidenceAuthFailRatioHigh}, judge.LabelCredentialStuffing, 0.85},
		{"risk is more certain", 0.93, []string{detect.EvidenceIDEnumeration}, judge.LabelVulnerabilityScanner, 0.93},
	}
	j := New("1.2.3", func() error { return nil })
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := j.Judge(context.Background(), []detect.Suspect{{SuspectID: "s00", Risk: tt.risk, Evidence: tt.evidence}})
			require.NoError(t, err)
			require.Len(t, got, 1)
			assert.Equal(t, judge.Verdict{
				SuspectID: "s00", Label: tt.label, Confidence: tt.conf,
				Probabilities: judge.Spread(tt.label, tt.conf), Judge: "onnx", Model: "1.2.3",
			}, got[0])
		})
	}
}

func TestJudge_FailsWhileTheModelDoes(t *testing.T) {
	broken := errors.New("no such tensor")
	j := New("1", func() error { return broken })
	_, err := j.Judge(context.Background(), []detect.Suspect{{SuspectID: "s00"}})
	require.ErrorIs(t, err, broken)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err = New("1", func() error { return nil }).Judge(ctx, []detect.Suspect{{SuspectID: "s00"}})
	require.ErrorIs(t, err, context.Canceled)
}
