package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const noisyDependabot = `version: 2
updates:
  - package-ecosystem: pip
    directory: /
    schedule: {interval: weekly}
`

func versionUpdatesCheck(t *testing.T, files map[string]string, dirs ...string) SettingCheck {
	t.Helper()

	dir := t.TempDir()
	writeFiles(t, dir, files)

	for _, d := range dirs {
		if err := os.MkdirAll(filepath.Join(dir, filepath.FromSlash(d)), 0o750); err != nil {
			t.Fatal(err)
		}
	}

	s := &DependabotSettings{}
	s.checkVersionUpdates(dir)

	for _, c := range s.Checks {
		if c.Check == "Dependabot version updates" {
			return c
		}
	}

	t.Fatalf("no version updates check in %+v", s.Checks)

	return SettingCheck{}
}

// A config picard cannot read or parse must not read as "no version updates".
func TestVersionUpdatesUnreadableConfigIsUnknown(t *testing.T) {
	for _, tc := range []struct {
		name  string
		files map[string]string
		dirs  []string
	}{
		{"malformed yaml", map[string]string{".github/dependabot.yml": "updates: [ {"}, nil},
		{"updates is a string", map[string]string{".github/dependabot.yml": "updates: nope"}, nil},
		{"top-level list", map[string]string{".github/dependabot.yml": "- a\n- b\n"}, nil},
		{"directory named dependabot.yml", nil, []string{".github/dependabot.yml"}},
		{"yaml malformed, yml valid", map[string]string{
			".github/dependabot.yml": noisyDependabot, ".github/dependabot.yaml": "updates: [ {"}, nil},
	} {
		c := versionUpdatesCheck(t, tc.files, tc.dirs...)
		if c.OK || !c.Unknown || !strings.Contains(c.Problem, "couldn't read or parse .github/dependabot.") {
			t.Errorf("%s: want unknown with a parse problem, got %+v", tc.name, c)
		}
	}
}

func TestVersionUpdatesUnchangedCases(t *testing.T) {
	if c := versionUpdatesCheck(t, map[string]string{".github/dependabot.yml": noisyDependabot}); c.OK || c.Unknown ||
		!strings.HasPrefix(c.Problem, "on for pip") {
		t.Errorf("noisy entry should be flagged: %+v", c)
	}

	if c := versionUpdatesCheck(t, nil); !c.OK || c.Unknown {
		t.Errorf("missing file should be ok: %+v", c)
	}

	if c := versionUpdatesCheck(t, map[string]string{".github/dependabot.yml": ""}); !c.OK || c.Unknown {
		t.Errorf("empty file should be ok: %+v", c)
	}

	// Both present: the .yaml file is the one read (the last that exists).
	c := versionUpdatesCheck(t, map[string]string{
		".github/dependabot.yml": "updates: [ {", ".github/dependabot.yaml": noisyDependabot})
	if c.OK || c.Unknown || !strings.HasPrefix(c.Problem, "on for pip") {
		t.Errorf("dependabot.yaml should win over a malformed dependabot.yml: %+v", c)
	}
}
