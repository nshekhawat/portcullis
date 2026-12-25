package model

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// maxDownload bounds a download whose size is not pinned, and the library
// unpacked from it.
const maxDownload = 256 << 20

// PullOptions configures Pull.
type PullOptions struct {
	Dir       string
	Precision string
	// Source replaces both download locations with one directory URL that holds
	// the same files, for networks without internet access. Digests are checked
	// all the same.
	Source string
	// SkipLibrary leaves out the ONNX Runtime library, for hosts that provide
	// their own.
	SkipLibrary bool
	// Progress is told what is being done, one line at a time. May be nil.
	Progress func(string)
	Client   *http.Client
}

// Pull downloads the model files, and the ONNX Runtime library for this
// platform, into a directory. Files that are already there are left alone, so
// it is safe to run on every start.
func Pull(ctx context.Context, opts PullOptions) error {
	if opts.Progress == nil {
		opts.Progress = func(string) {}
	}
	if opts.Client == nil {
		opts.Client = &http.Client{Timeout: 15 * time.Minute}
	}
	encoder, ok := encoderFiles[opts.Precision]
	if !ok {
		return fmt.Errorf("unknown model precision %q", opts.Precision)
	}
	if err := os.MkdirAll(opts.Dir, 0o755); err != nil { //nolint:gosec // the files are public
		return fmt.Errorf("failed to create the model directory: %w", err)
	}

	for _, f := range []file{tokenizerFile, encoder} {
		present, err := f.installed(opts.Dir)
		if err != nil {
			return err
		}
		if present {
			opts.Progress(f.name + ": already installed")
			continue
		}
		if err := opts.install(ctx, f, filepath.Join(opts.Dir, f.name)); err != nil {
			return err
		}
	}
	if opts.SkipLibrary {
		return nil
	}
	return opts.pullLibrary(ctx)
}

// pullLibrary installs the ONNX Runtime library for this platform.
func (o *PullOptions) pullLibrary(ctx context.Context) error {
	target := filepath.Join(o.Dir, libraryName())
	if _, err := os.Stat(target); err == nil {
		o.Progress(libraryName() + ": already installed")
		return nil
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	archive, ok := runtimeArchives[platform]
	if !ok {
		return fmt.Errorf("there is no official ONNX Runtime download for %s: install version %s or later yourself "+
			"and set its path, or leave out the library", platform, runtimeVersion)
	}

	// The archive gets a directory of its own, so that replicas which share the
	// model directory can start at the same time.
	tmpDir, err := os.MkdirTemp(o.Dir, ".library-*")
	if err != nil {
		return fmt.Errorf("failed to write to the model directory: %w", err)
	}
	defer func() { _ = os.RemoveAll(tmpDir) }()
	tmp := filepath.Join(tmpDir, archive.name)
	if err := o.install(ctx, archive, tmp); err != nil {
		return err
	}
	if err := unpackLibrary(tmp, target); err != nil {
		return fmt.Errorf("failed to unpack %s: %w", archive.name, err)
	}
	o.Progress(libraryName() + ": installed")
	return nil
}

// install downloads one file, checks it, and only then gives it its name.
func (o *PullOptions) install(ctx context.Context, f file, target string) error {
	source := f.source
	if o.Source != "" {
		source = strings.TrimSuffix(o.Source, "/")
	}
	url := source + "/" + f.name
	o.Progress("downloading " + url)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, http.NoBody)
	if err != nil {
		return fmt.Errorf("invalid download address: %w", err)
	}
	resp, err := o.Client.Do(req)
	if err != nil {
		return fmt.Errorf("failed to download %s: %w", f.name, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("failed to download %s: the server answered %s", f.name, resp.Status)
	}

	limit := f.size
	if limit == 0 {
		limit = maxDownload
	}
	h := sha256.New()
	return writeFile(target, func(w io.Writer) error {
		n, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, limit+1))
		if err != nil {
			return fmt.Errorf("failed to download %s: %w", f.name, err)
		}
		if got := hex.EncodeToString(h.Sum(nil)); got != f.sha256 {
			return fmt.Errorf("refusing %s: its SHA-256 digest is %s after %d bytes, expected %s", f.name, got, n, f.sha256)
		}
		return nil
	})
}

// unpackLibrary extracts the shared library from a release archive.
func unpackLibrary(archive, target string) error {
	in, err := os.Open(archive) //nolint:gosec // a path this package just wrote
	if err != nil {
		return err
	}
	defer func() { _ = in.Close() }()
	gz, err := gzip.NewReader(in)
	if err != nil {
		return err
	}
	defer func() { _ = gz.Close() }()

	tr := tar.NewReader(gz)
	for {
		header, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return errors.New("the archive holds no ONNX Runtime library")
		}
		if err != nil {
			return err
		}
		// The library itself is a regular file with the version in its name; the
		// unversioned names next to it are links.
		if header.Typeflag != tar.TypeReg || path.Base(path.Dir(header.Name)) != "lib" ||
			!isLibrary(path.Base(header.Name)) {
			continue
		}
		if header.Size > maxDownload {
			return fmt.Errorf("%s is implausibly large", header.Name)
		}
		return writeFile(target, func(w io.Writer) error {
			_, err := io.CopyN(w, tr, header.Size)
			return err
		})
	}
}

// isLibrary reports whether a file in the archive's lib directory is the ONNX
// Runtime library, as opposed to the provider libraries shipped with it.
func isLibrary(name string) bool {
	return strings.HasPrefix(name, "libonnxruntime.") &&
		(strings.Contains(name, ".so") || strings.HasSuffix(name, ".dylib"))
}

// writeFile creates a file through a temporary one, so a reader never sees half
// of it and a failure leaves nothing behind under the final name.
func writeFile(target string, write func(io.Writer) error) (err error) {
	tmp, err := os.CreateTemp(filepath.Dir(target), ".download-*")
	if err != nil {
		return fmt.Errorf("failed to write to the model directory: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tmp.Close()
			_ = os.Remove(tmp.Name())
		}
	}()

	if err := write(tmp); err != nil {
		return err
	}
	if err := tmp.Chmod(0o644); err != nil {
		return fmt.Errorf("failed to write %s: %w", filepath.Base(target), err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to write %s: %w", filepath.Base(target), err)
	}
	if err := os.Rename(tmp.Name(), target); err != nil {
		return fmt.Errorf("failed to write %s: %w", filepath.Base(target), err)
	}
	return nil
}
