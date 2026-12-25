package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"go.uber.org/zap"

	"github.com/nshekhawat/portcullis/internal/config"
	"github.com/nshekhawat/portcullis/internal/inspect"
	"github.com/nshekhawat/portcullis/internal/metrics"
	"github.com/nshekhawat/portcullis/internal/model"
	"github.com/nshekhawat/portcullis/internal/scoring"
	"github.com/nshekhawat/portcullis/internal/signals"
)

const modelUsage = `Usage:
  portcullis model pull  [flags]  Download the request classifier and ONNX Runtime
  portcullis model check [flags] [request ...]
                                  Load the installed classifier and score requests,
                                  each written like "GET /search?q=shoes"

The flags default to judgment.model in the configuration.
`

// runModel manages the files of the local request classifier.
func runModel(args []string) error {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, modelUsage)
		return errors.New("a subcommand is required")
	}
	command := args[0]
	if command != "pull" && command != "check" {
		fmt.Fprint(os.Stderr, modelUsage)
		if command == "help" || command == "-h" || command == "--help" {
			return nil
		}
		return fmt.Errorf("unknown subcommand %q", command)
	}

	fs := flag.NewFlagSet("model "+command, flag.ContinueOnError)
	configPath := fs.String("config", os.Getenv("CONFIG_PATH"), "path to the configuration file")
	dir := fs.String("dir", "", "model directory")
	precision := fs.String("precision", "", `encoder precision, "default" or "int8"`)
	source := fs.String("source", "", "directory URL to download from instead of the default addresses")
	library := fs.String("library", "", "path of an ONNX Runtime library to use instead of downloading one")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil
		}
		return err
	}

	cfg, err := config.Load(*configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	settings := cfg.Judgment.Model
	for _, override := range []struct{ from, to *string }{
		{dir, &settings.Dir}, {precision, &settings.Precision}, {source, &settings.Source}, {library, &settings.Library},
	} {
		if *override.from != "" {
			*override.to = *override.from
		}
	}

	if command == "check" {
		return checkModel(&settings, fs.Args())
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return pullModel(ctx, &settings, func(line string) { fmt.Println(line) })
}

// pullModel downloads the files a model configuration needs.
func pullModel(ctx context.Context, settings *config.ModelConfig, progress func(string)) error {
	dir, err := modelDir(settings)
	if err != nil {
		return err
	}
	if err := model.Pull(ctx, model.PullOptions{
		Dir: dir, Precision: settings.Precision, Source: settings.Source,
		SkipLibrary: settings.Library != "", Progress: progress,
	}); err != nil {
		return err
	}
	progress("model ready in " + dir)
	return nil
}

// loadModel loads the installed classifier.
func loadModel(settings *config.ModelConfig) (*model.Classifier, error) {
	dir, err := modelDir(settings)
	if err != nil {
		return nil, err
	}
	return model.Load(model.Options{Dir: dir, Precision: settings.Precision, Library: settings.Library})
}

// modelDir returns the configured model directory or the default one.
func modelDir(settings *config.ModelConfig) (string, error) {
	if settings.Dir != "" {
		return settings.Dir, nil
	}
	return model.DefaultDir()
}

// classifier is the loaded model with the scorer that feeds it. A nil
// classifier, which is what every judge but "onnx" runs with, does nothing.
type classifier struct {
	model  *model.Classifier
	scorer *scoring.Scorer
}

// buildClassifier loads the model and starts scoring if the configured judge
// needs it.
func buildClassifier(ctx context.Context, cfg *config.Config, onSuspect func(), logger *zap.Logger) (*classifier, error) {
	if cfg.Judgment.Judge != config.JudgeONNX {
		return nil, nil
	}
	settings := &cfg.Judgment.Model
	if settings.AutoPull {
		if err := pullModel(ctx, settings, func(line string) { logger.Info("model: " + line) }); err != nil {
			return nil, fmt.Errorf("judgment.model.auto_pull: %w", err)
		}
	}
	loaded, err := loadModel(settings)
	if err != nil {
		hint := `set judgment.judge to "rules" to run without the model`
		if errors.Is(err, model.ErrNotInstalled) {
			hint = `run "portcullis model pull" or set judgment.model.auto_pull, or ` + hint
		}
		return nil, fmt.Errorf("judgment.judge %q: %w (%s)", config.JudgeONNX, err, hint)
	}
	return &classifier{
		model: loaded,
		scorer: scoring.New(scoring.Options{
			Model: loaded, Threshold: settings.Threshold, Workers: settings.Workers,
			OnSuspect: onSuspect, Observer: metrics.NewScoringObserver(metrics.DefaultMetrics),
		}),
	}, nil
}

// risks returns the source of model risks for the controller.
func (c *classifier) risks() func() map[string]float64 {
	if c == nil {
		return nil
	}
	return c.scorer.Risks
}

// score returns the receiver of served requests for the guard.
func (c *classifier) score() func(string, *inspect.View, int, signals.Threat) {
	if c == nil {
		return nil
	}
	return c.scorer.Submit
}

// close stops scoring and releases the model.
func (c *classifier) close() {
	if c != nil {
		c.scorer.Close()
		c.model.Close()
	}
}

// checkModel proves that the classifier loads and answers, and shows what it and
// the inspection rules make of each request.
func checkModel(settings *config.ModelConfig, requests []string) error {
	loaded, err := loadModel(settings)
	if err != nil {
		return err
	}
	defer loaded.Close()

	if len(requests) == 0 {
		requests = []string{"GET /", "GET /.env"}
	}
	rules := inspect.New(inspect.Options{})
	fmt.Printf("model %s loaded, requests are suspicious from %.1f\n", loaded.Version(), settings.Threshold)
	for _, request := range requests {
		method, target, ok := strings.Cut(request, " ")
		if !ok {
			return fmt.Errorf("%q is not a request: write it like \"GET /search?q=shoes\"", request)
		}
		view := inspect.Describe(method, target, "")
		started := time.Now()
		score, err := loaded.Score(view.Text())
		if err != nil {
			return err
		}
		took := time.Since(started).Round(100 * time.Microsecond)
		fmt.Printf("score %5.1f  rule %-28s %5s  %s\n", score, describeFinding(rules.Inspect(view)), took, request)
	}
	return nil
}

// describeFinding names the rule a request matched, and says so if that alone
// gets it refused in enforce mode.
func describeFinding(f inspect.Finding) string {
	switch {
	case f.Rule == "":
		return "-"
	case f.Threat.Blockable():
		return f.Rule + " (refused)"
	default:
		return f.Rule
	}
}
