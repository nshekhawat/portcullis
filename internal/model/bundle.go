// Package model runs the local request classifier: a small ONNX encoder that
// reads one HTTP request as text and returns how much it looks like an attack.
//
// The model files and the ONNX Runtime library are not part of Portcullis. They
// are fetched once by "portcullis model pull", checked against digests compiled
// into the binary, and loaded in process. Scoring does no network I/O.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
)

// Encoder precisions. The int8 encoder is a third faster and slightly less
// accurate.
const (
	PrecisionDefault = "default"
	PrecisionInt8    = "int8"
)

// The model revision this version of Portcullis was measured with.
const (
	modelSource  = "https://huggingface.co/divergentlabs/alderson/resolve/" + modelRevision + "/onnx"
	modelVersion = "1.0.0"

	modelRevision = "a46d307c83140c455e5c640241f201c962e43689"
)

// ONNX Runtime release that provides the shared library.
const (
	runtimeVersion = "1.32.0"
	runtimeSource  = "https://github.com/microsoft/onnxruntime/releases/download/v" + runtimeVersion
)

// ErrNotInstalled means the model files are not in the model directory.
var ErrNotInstalled = errors.New("model is not installed")

// file is one download, pinned by size and digest.
type file struct {
	name   string
	source string
	sha256 string
	size   int64
}

var tokenizerFile = file{
	name: "tokenizer.json", source: modelSource, size: 3583228,
	sha256: "6c8aaa9a542084f2457eab775d4eeb51f92a70c0fd9de28d5edb0ddec3c08d30",
}

// encoderFiles maps a precision to its encoder.
var encoderFiles = map[string]file{
	PrecisionDefault: {
		name: "encoder.onnx", source: modelSource, size: 34228638,
		sha256: "f99a313d4e76fbd42765b0ed69ec343e7b75628983b2872cf0af10d4cf448335",
	},
	PrecisionInt8: {
		name: "encoder_int8.onnx", source: modelSource, size: 32938569,
		sha256: "f97f251ca6c87a63d9adf8374827ee3e353f32b0ae912597f423754a979f2110",
	},
}

// runtimeArchives maps GOOS/GOARCH to the official release archive.
var runtimeArchives = map[string]file{
	"linux/amd64": {
		name: "onnxruntime-linux-x64-" + runtimeVersion + ".tgz", source: runtimeSource,
		sha256: "bb169b7e374731730d2ae406fb39de7be4b315f413a9132efe896261c31bb503",
	},
	"linux/arm64": {
		name: "onnxruntime-linux-aarch64-" + runtimeVersion + ".tgz", source: runtimeSource,
		sha256: "81a46251dd90da4122f4b9ceb4433f836fbc79ee1eddffca7c09033af81a1939",
	},
	"darwin/arm64": {
		name: "onnxruntime-osx-arm64-" + runtimeVersion + ".tgz", source: runtimeSource,
		sha256: "8ddca23f532b9d4fbb279ba9b08dab6c0ac94fdc9aec2eb44a1db7049216c043",
	},
}

// ValidPrecision reports whether there is an encoder for a precision.
func ValidPrecision(precision string) bool {
	_, ok := encoderFiles[precision]
	return ok
}

// DefaultDir is where the model lives when no directory is configured.
func DefaultDir() (string, error) {
	cache, err := os.UserCacheDir()
	if err != nil {
		return "", fmt.Errorf("no default model directory, set one explicitly: %w", err)
	}
	return filepath.Join(cache, "portcullis", "model"), nil
}

// libraryName is the file name of the ONNX Runtime library in a model directory.
func libraryName() string {
	if runtime.GOOS == "darwin" {
		return "libonnxruntime.dylib"
	}
	return "libonnxruntime.so"
}

// read returns a file from the model directory after checking its digest, so
// nothing that was altered on disk is ever parsed or loaded.
func (f file) read(dir string) ([]byte, error) {
	data, err := os.ReadFile(filepath.Join(dir, f.name)) //nolint:gosec // the directory is operator configuration
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("%w: %s is missing from %s", ErrNotInstalled, f.name, dir)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read the model: %w", err)
	}
	if sum := sha256.Sum256(data); hex.EncodeToString(sum[:]) != f.sha256 {
		return nil, fmt.Errorf("%s in %s does not match its expected SHA-256 digest", f.name, dir)
	}
	return data, nil
}

// installed reports whether a file is present with the right content.
func (f file) installed(dir string) (bool, error) {
	in, err := os.Open(filepath.Join(dir, f.name)) //nolint:gosec // the directory is operator configuration
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("failed to read the model: %w", err)
	}
	defer func() { _ = in.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, in); err != nil {
		return false, fmt.Errorf("failed to read %s: %w", f.name, err)
	}
	return hex.EncodeToString(h.Sum(nil)) == f.sha256, nil
}
