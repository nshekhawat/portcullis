package model

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
)

// maxTokens is the longest input the encoder was trained on. Anything after it
// is not scored.
const maxTokens = 256

// buckets are the input lengths the encoder is run with. Padding to a few fixed
// lengths keeps the runtime from allocating for every new one.
var buckets = [...]int{64, 128, maxTokens}

// Options configures Load.
type Options struct {
	Dir       string
	Precision string
	// Library is the path of the ONNX Runtime library. Empty means the one in
	// Dir, or else the one the system finds.
	Library string
}

// session runs the encoder on one padded input.
type session interface {
	run(ids, mask []int64) (float32, error)
	close()
}

// Classifier scores requests. It is safe for concurrent use.
type Classifier struct {
	tokens  *tokenizer
	session session
}

// Supported reports whether this build can run the model at all.
func Supported() bool { return supported }

// Load verifies the installed model against its pinned digests and loads it.
func Load(opts Options) (*Classifier, error) {
	if !supported {
		return nil, errUnsupported
	}
	encoder, ok := encoderFiles[opts.Precision]
	if !ok {
		return nil, fmt.Errorf("unknown model precision %q", opts.Precision)
	}
	tokenizerData, err := tokenizerFile.read(opts.Dir)
	if err != nil {
		return nil, err
	}
	tokens, err := newTokenizer(tokenizerData)
	if err != nil {
		return nil, err
	}
	encoderData, err := encoder.read(opts.Dir)
	if err != nil {
		return nil, err
	}

	library := opts.Library
	if library == "" {
		local := filepath.Join(opts.Dir, libraryName())
		if _, statErr := os.Stat(local); statErr == nil {
			library = local
		}
	}
	s, err := newSession(library, encoderData)
	if err != nil {
		return nil, fmt.Errorf("failed to load the model: %w", err)
	}
	return &Classifier{tokens: tokens, session: s}, nil
}

// Version names the model revision that scores are made with.
func (c *Classifier) Version() string { return modelVersion }

// Score returns the log-odds, as the model sees them, that a request described
// by inspect.View.Text is an attack. Zero is undecided. The number is not
// calibrated: see docs/BENCHMARKS.md for what a threshold catches.
//
// It runs one inference on the calling goroutine, which takes milliseconds, so
// it must not be called from the request path.
func (c *Classifier) Score(text string) (float64, error) {
	tokens := c.tokens.encode(text, maxTokens)
	size := maxTokens
	for _, b := range buckets {
		if len(tokens) <= b {
			size = b
			break
		}
	}
	ids, mask := make([]int64, size), make([]int64, size)
	for i := range ids {
		if i < len(tokens) {
			ids[i], mask[i] = int64(tokens[i]), 1
		} else {
			ids[i] = int64(c.tokens.pad)
		}
	}

	logit, err := c.session.run(ids, mask)
	if err != nil {
		return 0, fmt.Errorf("failed to score a request: %w", err)
	}
	if score := float64(logit); !math.IsNaN(score) && !math.IsInf(score, 0) {
		return score, nil
	}
	return 0, fmt.Errorf("failed to score a request: the model returned %v", logit)
}

// Close releases the model. No call to Score may be running or follow.
func (c *Classifier) Close() { c.session.close() }
