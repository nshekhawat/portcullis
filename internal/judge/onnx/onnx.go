// Package onnx implements the judge that combines the local request classifier
// with the rules judge.
//
// The classifier has done its work by the time a suspect gets here: requests
// are scored in the background as they are served, and a suspect carries the
// resulting risk. Judging is therefore instant and does no I/O.
package onnx

import (
	"context"
	"fmt"

	"github.com/nshekhawat/portcullis/internal/detect"
	"github.com/nshekhawat/portcullis/internal/judge"
	"github.com/nshekhawat/portcullis/internal/judge/rules"
)

// Name identifies this judge in audit records and metrics.
const Name = "onnx"

// Judge returns, for each suspect, whichever is more certain: the classifier
// that the client is attacking, or the rules about what else it is doing.
type Judge struct {
	version string
	health  func() error
	rules   *rules.Judge
}

// New returns the judge. The version names the model in audit records, and
// health reports why the classifier is not working, or nil.
func New(version string, health func() error) *Judge {
	return &Judge{version: version, health: health, rules: rules.New()}
}

// Name returns "onnx".
func (j *Judge) Name() string { return Name }

// Judge implements judge.Judge. It fails while the classifier does, so that the
// circuit breaker hands over to the fallback judge and the outage is visible.
func (j *Judge) Judge(ctx context.Context, suspects []detect.Suspect) ([]judge.Verdict, error) {
	if err := j.health(); err != nil {
		return nil, fmt.Errorf("the request classifier is failing: %w", err)
	}
	verdicts, err := j.rules.Judge(ctx, suspects)
	if err != nil {
		return nil, err
	}
	risks := make(map[string]float64, len(suspects))
	for i := range suspects {
		risks[suspects[i].SuspectID] = suspects[i].Risk
	}
	for i := range verdicts {
		v := &verdicts[i]
		v.Judge = Name
		v.Model = j.version
		if risk := risks[v.SuspectID]; risk > v.Confidence {
			v.Label = judge.LabelVulnerabilityScanner
			v.Confidence = risk
			v.Probabilities = judge.Spread(v.Label, risk)
		}
	}
	return verdicts, nil
}

// Judge is a judge.Judge.
var _ judge.Judge = (*Judge)(nil)
