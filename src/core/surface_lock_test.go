package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func lockDir(t *testing.T, names ...string) string {
	t.Helper()

	dir := t.TempDir()

	for _, name := range names {
		src := "testdata/pan-uv.lock"
		if name == "package-lock.json" {
			src = "testdata/ui-package-lock.json"
		}

		data, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}

		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	return dir
}

// A directory with no lock surface reads, or an explicit lock of a kind it does not read,
// fails with an error saying what surface supports and naming what was found, not a
// missing-file or TOML parse error from reading it as a uv.lock.
func TestSurfaceRefusesLocksItDoesNotRead(t *testing.T) {
	cases := []struct {
		name    string
		files   []string
		lock    string
		want    []string
		notWant string
	}{
		{"empty directory", nil, "", []string{"surface supports uv.lock, package-lock.json and go.mod", "found none"}, "which scan reads"},
		{"Pipfile.lock only", []string{"Pipfile.lock"}, "", []string{"surface supports", "found Pipfile.lock, which scan reads but surface does not"}, ""},
		{"yarn.lock only", []string{"yarn.lock"}, "", []string{"surface supports", "found yarn.lock, which scan reads but surface does not"}, ""},
		{"requirements.txt only", []string{"requirements.txt"}, "", []string{"surface supports", "found requirements.txt, which scan reads but surface does not"}, ""},
		{"explicit Pipfile.lock", []string{"Pipfile.lock"}, "Pipfile.lock", []string{"surface supports", "Pipfile.lock"}, ""},
		{"explicit yarn.lock", []string{"yarn.lock"}, "yarn.lock", []string{"surface supports", "yarn.lock"}, ""},
		{"explicit requirements-dev.txt", []string{"requirements-dev.txt"}, "requirements-dev.txt", []string{"surface supports", "requirements-dev.txt"}, ""},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			dir := lockDir(t, c.files...)

			opts := SurfaceOptions{Directory: dir}
			if c.lock != "" {
				opts.LockFile = filepath.Join(dir, c.lock)
			}

			_, err := AnalyzeProjectSurface(opts)
			if err == nil {
				t.Fatal("want an error, got none")
			}

			for _, w := range c.want {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error = %q, want it to contain %q", err, w)
				}
			}

			if c.notWant != "" && strings.Contains(err.Error(), c.notWant) {
				t.Errorf("error = %q, should not contain %q", err, c.notWant)
			}
		})
	}
}

// The locks surface does read still reach analysis: the error, if any, is never the
// unsupported-lock one, and a lone supported lock raises no warning.
func TestSurfaceStillReadsSupportedLocks(t *testing.T) {
	for _, name := range []string{"uv.lock", "package-lock.json", "go.mod"} {
		t.Run(name, func(t *testing.T) {
			buf := captureLog(t)
			dir := lockDir(t, name)

			_, err := AnalyzeProjectSurface(SurfaceOptions{Directory: dir, Target: Target{Python: "3.12", OS: "linux", Arch: "x86_64"}})
			if err != nil && strings.Contains(err.Error(), "surface supports") {
				t.Errorf("%s was refused: %v", name, err)
			}

			if strings.Contains(buf.String(), "more than one lock file") {
				t.Errorf("warned for a lone %s: %s", name, buf.String())
			}
		})
	}
}

// With several locks surface keeps its own order (uv.lock, package-lock.json, go.mod) and
// warns, naming the chosen file and every skipped one, including those only scan reads.
func TestSurfaceWarnsWhenSeveralLocksArePresent(t *testing.T) {
	buf := captureLog(t)
	dir := lockDir(t, "Pipfile.lock", "package-lock.json")

	got, err := resolveSurfaceLock(SurfaceOptions{Directory: dir})
	if err != nil {
		t.Fatal(err)
	}

	if filepath.Base(got) != "package-lock.json" {
		t.Errorf("chose %q, want package-lock.json", got)
	}

	for _, w := range []string{"package-lock.json", "Pipfile.lock", "more than one lock file"} {
		if !strings.Contains(buf.String(), w) {
			t.Errorf("log = %q, want it to contain %q", buf.String(), w)
		}
	}

	both := lockDir(t, "uv.lock", "package-lock.json")

	if got, _ := resolveSurfaceLock(SurfaceOptions{Directory: both}); filepath.Base(got) != "uv.lock" {
		t.Errorf("chose %q, want uv.lock first", got)
	}
}

// A renamed uv lock passed with --lock keeps working: only the lock kinds scan reads
// and surface does not are refused.
func TestSurfaceKeepsACustomNamedLock(t *testing.T) {
	dir := lockDir(t, "my-uv.lock")

	got, err := resolveSurfaceLock(SurfaceOptions{Directory: dir, LockFile: filepath.Join(dir, "my-uv.lock")})
	if err != nil || filepath.Base(got) != "my-uv.lock" {
		t.Errorf("got %q, %v; want my-uv.lock accepted", got, err)
	}
}
