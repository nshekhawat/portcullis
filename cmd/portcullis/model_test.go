package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRunModel_Errors(t *testing.T) {
	// Without a file of its own the command would pick up the one in the
	// working directory, or the settings of whoever runs the tests.
	configFile := filepath.Join(t.TempDir(), "config.yaml")
	require.NoError(t, os.WriteFile(configFile, []byte("judgment: { judge: rules }\n"), 0o600))
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()

	tests := []struct {
		name string
		args []string
		want string
	}{
		{"no subcommand", nil, "subcommand is required"},
		{"unknown subcommand", []string{"push"}, "unknown subcommand"},
		{"unknown precision", []string{"pull", "-precision", "fp64"}, "precision"},
		{"mirror without the files", []string{"pull", "-source", srv.URL}, "404"},
		{"nothing installed", []string{"check"}, "model"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			args := tt.args
			if len(args) > 0 {
				args = append(args, "-config", configFile, "-dir", t.TempDir())
			}
			assert.ErrorContains(t, runModel(args), tt.want)
		})
	}
	assert.NoError(t, runModel([]string{"help"}))
}
