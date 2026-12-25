package model

import (
	"cmp"
	"encoding/json"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// installedModel loads the model named by PORTCULLIS_JUDGMENT_MODEL_DIR, or skips. The
// model is a download, so these tests only run where someone asked for them.
func installedModel(tb testing.TB) *Classifier {
	tb.Helper()
	dir := os.Getenv("PORTCULLIS_JUDGMENT_MODEL_DIR")
	if dir == "" {
		tb.Skip("PORTCULLIS_JUDGMENT_MODEL_DIR is not set; run \"portcullis model pull\" first")
	}
	c, err := Load(Options{Dir: dir, Precision: cmp.Or(os.Getenv("PORTCULLIS_JUDGMENT_MODEL_PRECISION"), PrecisionDefault)})
	require.NoError(tb, err)
	tb.Cleanup(c.Close)
	return c
}

// reference.json holds token ids and scores produced by the tokenizer and
// runtime the model was published for.
func TestScore_MatchesTheReference(t *testing.T) {
	c := installedModel(t)
	data, err := os.ReadFile("testdata/reference.json")
	require.NoError(t, err)
	var rows []struct {
		Text  string  `json:"text"`
		IDs   []int32 `json:"ids"`
		Logit float64 `json:"logit"`
	}
	require.NoError(t, json.Unmarshal(data, &rows))
	require.NotEmpty(t, rows)

	var wg sync.WaitGroup
	for _, row := range rows {
		assert.Equal(t, row.IDs, c.tokens.encode(row.Text, maxTokens), "tokens of %q", row.Text)
		// Concurrently, which is how it is used.
		wg.Go(func() {
			got, err := c.Score(row.Text)
			assert.NoError(t, err)
			assert.InDelta(t, row.Logit, got, 0.02, "score of %q", row.Text)
		})
	}
	wg.Wait()
}

func BenchmarkScore(b *testing.B) {
	c := installedModel(b)
	for b.Loop() {
		if _, err := c.Score("method=GET path=/api/v1/orders/42 query=page=2&limit=50"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncode(b *testing.B) {
	c := installedModel(b)
	for name, text := range map[string]string{
		"typical": "method=GET path=/api/v1/orders/42 query=page=2&limit=50",
		"hostile": strings.Repeat("a", 2048), // the most merging the text limit allows
	} {
		b.Run(name, func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				c.tokens.encode(text, maxTokens)
			}
		})
	}
}
