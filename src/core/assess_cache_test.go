package core

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
)

// noUserCacheDir makes os.UserCacheDir fail by clearing the variables Go reads for it.
func noUserCacheDir(t *testing.T) {
	t.Helper()

	switch runtime.GOOS {
	case "windows":
		t.Setenv("LocalAppData", "")
	case "plan9":
		t.Skip("os.UserCacheDir reads $home on plan9; not covered")
	default:
		t.Setenv("XDG_CACHE_HOME", "")
		t.Setenv("HOME", "")
	}

	if _, err := os.UserCacheDir(); err == nil {
		t.Skip("could not make os.UserCacheDir fail on " + runtime.GOOS)
	}
}

// isolatedTemp points the process temp dir at a fresh empty directory.
func isolatedTemp(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()

	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	t.Setenv("TMPDIR", dir)

	return dir
}

func captureLog(t *testing.T) *bytes.Buffer {
	t.Helper()

	var buf bytes.Buffer

	old := log.Logger
	log.Logger = zerolog.New(&buf)

	t.Cleanup(func() { log.Logger = old })

	return &buf
}

// logged is how a path appears inside a JSON log line.
func logged(path string) string {
	b, _ := json.Marshal(path)

	return strings.Trim(string(b), `"`)
}

func TestDefaultCachePathHasNoSharedTempFallback(t *testing.T) {
	noUserCacheDir(t)

	temp := isolatedTemp(t)

	got := DefaultCachePath()
	if got != "" {
		t.Errorf("DefaultCachePath() = %q with no user cache dir, want empty (no shared-dir fallback)", got)
	}

	if strings.HasPrefix(got, temp) {
		t.Errorf("cache path %q is under the shared temp dir", got)
	}
}

func TestCachedAssessorWithEmptyPathDoesNotCache(t *testing.T) {
	temp := isolatedTemp(t)

	cwd := t.TempDir()
	t.Chdir(cwd)

	buf := captureLog(t)

	calls := 0
	cache := &CachedAssessor{Inner: countingAssessor{calls: &calls}}
	in := AssessInput{Package: "locks", Version: "1", Advisory: Advisory{ID: "A"}}

	for i := 0; i < 2; i++ {
		a, err := cache.Assess(context.Background(), in)
		if err != nil || a == nil {
			t.Fatalf("Assess with an empty path = %v, %v; want an assessment and no error", a, err)
		}
	}

	if calls != 1 {
		t.Errorf("inner called %d times, want 1 (in-process memo still applies)", calls)
	}

	for _, dir := range []string{temp, cwd} {
		if entries, _ := os.ReadDir(dir); len(entries) != 0 {
			t.Errorf("%s not empty after an uncached run: %v", dir, entries)
		}
	}

	if buf.Len() != 0 {
		t.Errorf("an empty path is not an error, but it logged %q", buf.String())
	}
}

func TestCachedAssessorSaveLeavesNoTempFilesAndParses(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "picard")
	path := filepath.Join(dir, "assessments.json")

	calls := 0
	cache := &CachedAssessor{Inner: countingAssessor{calls: &calls}, Path: path}

	if _, err := cache.Assess(context.Background(), AssessInput{Advisory: Advisory{ID: "A"}}); err != nil {
		t.Fatal(err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}

	if len(entries) != 1 || entries[0].Name() != "assessments.json" {
		t.Errorf("directory holds %v, want only assessments.json (no stray temp files)", entries)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]*Assessment
	if err := json.Unmarshal(data, &got); err != nil || len(got) != 1 {
		t.Errorf("cache file does not parse to one entry: %v, %d entries", err, len(got))
	}

	if runtime.GOOS != "windows" {
		info, err := os.Stat(dir)
		if err != nil {
			t.Fatal(err)
		}

		if perm := info.Mode().Perm(); perm != 0o700 {
			t.Errorf("cache directory mode = %o, want 700", perm)
		}
	}
}

func TestCachedAssessorWarnsWhenTheCacheCannotBeWritten(t *testing.T) {
	// A path under a regular file cannot be created, on every platform.
	blocker := filepath.Join(t.TempDir(), "blocker")
	if err := os.WriteFile(blocker, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(blocker, "picard", "assessments.json")
	buf := captureLog(t)

	calls := 0
	cache := &CachedAssessor{Inner: countingAssessor{calls: &calls}, Path: path}

	a, err := cache.Assess(context.Background(), AssessInput{Advisory: Advisory{ID: "A"}})
	if err != nil || a == nil || a.Affects != "code" {
		t.Fatalf("a cache write failure must still return the assessment, got %v, %v", a, err)
	}

	out := buf.String()
	if !strings.Contains(out, `"level":"warn"`) || !strings.Contains(out, logged(path)) {
		t.Errorf("no warning naming %s, got log %q", path, out)
	}
}

func TestCachedAssessorWarnsOnCorruptCacheAndReplacesIt(t *testing.T) {
	path := filepath.Join(t.TempDir(), "assessments.json")
	if err := os.WriteFile(path, []byte(`{"truncated": {"affects": "co`), 0o600); err != nil {
		t.Fatal(err)
	}

	buf := captureLog(t)

	calls := 0
	cache := &CachedAssessor{Inner: countingAssessor{calls: &calls}, Path: path}

	if _, err := cache.Assess(context.Background(), AssessInput{Advisory: Advisory{ID: "A"}}); err != nil {
		t.Fatal(err)
	}

	out := buf.String()
	if !strings.Contains(out, `"level":"warn"`) || !strings.Contains(out, logged(path)) {
		t.Errorf("no warning naming the corrupt cache %s, got log %q", path, out)
	}

	if calls != 1 {
		t.Errorf("inner called %d times, want 1 (started empty)", calls)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	var got map[string]*Assessment
	if err := json.Unmarshal(data, &got); err != nil || len(got) != 1 {
		t.Errorf("corrupt cache was not replaced by a valid one: %v, %d entries", err, len(got))
	}
}
