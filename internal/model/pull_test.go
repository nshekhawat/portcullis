package model

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// serve answers every request with the given content.
func serve(t *testing.T, status int, content []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(content)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func pinned(name string, content []byte) file {
	sum := sha256.Sum256(content)
	return file{name: name, sha256: hex.EncodeToString(sum[:]), size: int64(len(content))}
}

func TestInstall(t *testing.T) {
	content := []byte("model bytes")
	tests := []struct {
		name    string
		status  int
		served  []byte
		wantErr string
	}{
		{"matching digest", http.StatusOK, content, ""},
		{"altered content", http.StatusOK, []byte("other bytes"), "refusing"},
		{"longer content", http.StatusOK, append(content, "extra"...), "refusing"},
		{"missing file", http.StatusNotFound, nil, "404"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			dir := t.TempDir()
			opts := PullOptions{
				Dir: dir, Source: serve(t, tt.status, tt.served) + "/", Client: http.DefaultClient, Progress: func(string) {},
			}
			f := pinned("m.bin", content)
			err := opts.install(context.Background(), f, filepath.Join(dir, f.name))

			entries, readErr := os.ReadDir(dir)
			require.NoError(t, readErr)
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				assert.Empty(t, entries, "a failed download leaves nothing behind")
				return
			}
			require.NoError(t, err)
			got, err := f.read(dir)
			require.NoError(t, err)
			assert.Equal(t, content, got)
			present, err := f.installed(dir)
			require.NoError(t, err)
			assert.True(t, present)
		})
	}
}

func TestPull_RefusesUnexpectedContent(t *testing.T) {
	dir := t.TempDir()
	err := Pull(context.Background(), PullOptions{
		Dir: dir, Precision: PrecisionDefault, Source: serve(t, http.StatusOK, []byte("not the model")),
	})
	require.ErrorContains(t, err, "refusing tokenizer.json")

	assert.Error(t, Pull(context.Background(), PullOptions{Dir: dir, Precision: "fp64"}))
}

func TestFileRead(t *testing.T) {
	dir := t.TempDir()
	f := pinned("m.bin", []byte("good"))

	_, err := f.read(dir)
	require.ErrorIs(t, err, ErrNotInstalled)

	require.NoError(t, os.WriteFile(filepath.Join(dir, "m.bin"), []byte("evil"), 0o600))
	_, err = f.read(dir)
	require.ErrorContains(t, err, "digest")
	require.NotErrorIs(t, err, ErrNotInstalled)
	present, err := f.installed(dir)
	require.NoError(t, err)
	assert.False(t, present, "an altered file is downloaded again")
}

func TestLoad_Errors(t *testing.T) {
	if !Supported() {
		_, err := Load(Options{Dir: t.TempDir(), Precision: PrecisionDefault})
		require.ErrorContains(t, err, "no model support")
		return
	}
	_, err := Load(Options{Dir: t.TempDir(), Precision: PrecisionDefault})
	require.ErrorIs(t, err, ErrNotInstalled)
	_, err = Load(Options{Dir: t.TempDir(), Precision: "fp64"})
	require.ErrorContains(t, err, "precision")
}

// releaseArchive builds an archive laid out like an ONNX Runtime release.
func releaseArchive(t *testing.T, headers []tar.Header, content string) string {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for i := range headers {
		h := headers[i]
		h.Mode = 0o755
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(content))
		}
		require.NoError(t, tw.WriteHeader(&h))
		if h.Typeflag == tar.TypeReg {
			_, err := tw.Write([]byte(content))
			require.NoError(t, err)
		}
	}
	require.NoError(t, tw.Close())
	require.NoError(t, gz.Close())
	path := filepath.Join(t.TempDir(), "release.tgz")
	require.NoError(t, os.WriteFile(path, buf.Bytes(), 0o600))
	return path
}

func TestUnpackLibrary(t *testing.T) {
	archive := releaseArchive(t, []tar.Header{
		{Name: "ort/include/libonnxruntime.so.h", Typeflag: tar.TypeReg},
		{Name: "ort/lib/libonnxruntime_providers_shared.so", Typeflag: tar.TypeReg},
		{Name: "ort/lib/libonnxruntime.so", Typeflag: tar.TypeSymlink, Linkname: "/etc/passwd"},
		{Name: "ort/lib/libonnxruntime.so.1.32.0", Typeflag: tar.TypeReg},
	}, "library")
	target := filepath.Join(t.TempDir(), "libonnxruntime.so")
	require.NoError(t, unpackLibrary(archive, target))

	info, err := os.Lstat(target)
	require.NoError(t, err)
	assert.True(t, info.Mode().IsRegular(), "the file, not a link to it")
	got, err := os.ReadFile(target)
	require.NoError(t, err)
	assert.Equal(t, "library", string(got))

	empty := releaseArchive(t, []tar.Header{{Name: "ort/LICENSE", Typeflag: tar.TypeReg}}, "text")
	assert.ErrorContains(t, unpackLibrary(empty, target), "no ONNX Runtime library")
}
