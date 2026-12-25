package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/nshekhawat/portcullis/internal/config"
	"github.com/nshekhawat/portcullis/internal/model"
)

const modelUsage = `Usage:
  portcullis model pull  [flags]  Download the request classifier and ONNX Runtime
  portcullis model check [flags]  Load the installed classifier and score a request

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
		return checkModel(&settings)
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

// checkModel proves that the classifier loads and answers.
func checkModel(settings *config.ModelConfig) error {
	classifier, err := loadModel(settings)
	if err != nil {
		return err
	}
	defer classifier.Close()

	const sample = "method=GET path=/.env"
	started := time.Now()
	score, err := classifier.Score(sample)
	if err != nil {
		return err
	}
	fmt.Printf("model %s works: %q scored %.2f in %s (threshold %.2f)\n",
		classifier.Version(), sample, score, time.Since(started).Round(100*time.Microsecond), settings.Threshold)
	return nil
}
