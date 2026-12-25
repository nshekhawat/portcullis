package model

import (
	"bufio"
	"encoding/json"
	"net/http"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/nshekhawat/portcullis/internal/inspect"
)

// sample is one line of requests.jsonl: requests written for this test, the
// benign ones chosen to be awkward rather than typical.
type sample struct {
	Attack bool   `json:"attack"`
	Method string `json:"method"`
	Path   string `json:"path"`
	Query  string `json:"query"`
	Body   string `json:"body"`
	Type   string `json:"type"`
	Status int    `json:"status"`
}

func (s *sample) view() *inspect.View {
	v := inspect.Describe(s.Method, s.Path+"?"+s.Query, "")
	v.Header = http.Header{"User-Agent": {"Mozilla/5.0"}, "Content-Type": {s.Type}}
	v.Body, v.ContentType = []byte(s.Body), s.Type
	return v
}

func readSamples(tb testing.TB) []sample {
	tb.Helper()
	f, err := os.Open("testdata/requests.jsonl")
	require.NoError(tb, err)
	defer func() { _ = f.Close() }()
	var out []sample
	for lines := bufio.NewScanner(f); lines.Scan(); {
		var s sample
		require.NoError(tb, json.Unmarshal(lines.Bytes(), &s))
		out = append(out, s)
	}
	return out
}

// The floors are a little below what was measured, to catch a change in how
// requests are rendered or tokenized, not to promise a detection rate: run with
// -v for the numbers quoted in docs/BENCHMARKS.md.
func TestScore_SeparatesAttacksFromAwkwardRequests(t *testing.T) {
	c := installedModel(t)
	rules := inspect.New(inspect.Options{})

	var attacks, benign []float64
	for _, s := range readSamples(t) {
		view := s.view()
		score, err := c.Score(view.Text())
		require.NoError(t, err)
		if s.Attack {
			attacks = append(attacks, score)
		} else {
			benign = append(benign, score)
		}
		t.Logf("attack=%-5v score=%5.1f status=%d rules=%-14v %.110s", s.Attack, score, s.Status, rules.Inspect(view).Rule, view.Text())
	}

	var wins float64
	for _, a := range attacks {
		for _, b := range benign {
			switch {
			case a > b:
				wins++
			case a == b:
				wins += 0.5
			}
		}
	}
	auc := wins / float64(len(attacks)*len(benign))
	share := func(scores []float64, threshold float64) float64 {
		n := 0
		for _, s := range scores {
			if s >= threshold {
				n++
			}
		}
		return 100 * float64(n) / float64(len(scores))
	}
	t.Logf("AUC %.3f over %d attacks and %d benign requests", auc, len(attacks), len(benign))
	for _, threshold := range []float64{-1, 0, 1, 2, 3} {
		t.Logf("threshold %+.0f: attacks flagged %.0f%%, benign flagged %.0f%%", threshold, share(attacks, threshold), share(benign, threshold))
	}
	assert.Greater(t, auc, 0.80)
}
