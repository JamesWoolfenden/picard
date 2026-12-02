package core

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

func TestResolveLockFileWarnsWhenSeveralPresent(t *testing.T) {
	dir := t.TempDir()

	for _, name := range []string{"uv.lock", "package-lock.json"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	var buf bytes.Buffer

	old := log.Logger
	log.Logger = zerolog.New(&buf)

	defer func() { log.Logger = old }()

	got := resolveLockFile(Options{Directory: dir})

	if filepath.Base(got) != "uv.lock" {
		t.Fatalf("still the first match: got %q, want uv.lock", got)
	}

	out := buf.String()
	if !strings.Contains(out, "package-lock.json") {
		t.Errorf("no warning naming the skipped package-lock.json, got log %q", out)
	}

	if !strings.Contains(out, "uv.lock") {
		t.Errorf("warning does not name the chosen uv.lock, got log %q", out)
	}
}

func TestResolveLockFileSilentWithOneFile(t *testing.T) {
	dir := t.TempDir()

	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	var buf bytes.Buffer

	old := log.Logger
	log.Logger = zerolog.New(&buf)

	defer func() { log.Logger = old }()

	resolveLockFile(Options{Directory: dir})

	if buf.Len() != 0 {
		t.Errorf("unexpected log for a single lock file: %q", buf.String())
	}
}
