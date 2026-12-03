package core

import (
	"os"
	"strings"
	"testing"
)

// Only --coverage (a coverage.py report) is Python-only: surface reads go.mod and
// package-lock.json (surface_scan.go) and --assess runs for every lock (scan.go), so the
// README's limitations must not say otherwise.
func TestReadmeLimitationsDoNotCallAssessOrSurfacePythonOnly(t *testing.T) {
	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}

	text := strings.ReplaceAll(string(raw), "\r\n", "\n")

	for _, line := range strings.Split(text, "\n") {
		if !strings.Contains(line, "Python-only") {
			continue
		}

		if strings.Contains(line, "`--assess`") || strings.Contains(line, "`surface` are") || strings.Contains(line, "`surface` is") {
			t.Errorf("README still calls --assess or surface Python-only: %q", line)
		}
	}

	found := false

	for _, line := range strings.Split(text, "\n") {
		if strings.Contains(line, "`--coverage`") && strings.Contains(line, "Python-only") {
			found = true
		}
	}

	if !found {
		t.Error("README does not state that --coverage is Python-only")
	}

	_, afterSurface, ok := strings.Cut(text, "- `surface` reads")
	if !ok {
		t.Fatal("README does not state which locks surface reads")
	}

	surfaceLine, _, _ := strings.Cut(afterSurface, "\n")

	for _, want := range []string{"`go.mod`", "`package-lock.json`", "`uv.lock`"} {
		if !strings.Contains(surfaceLine, want) {
			t.Errorf("README's surface line does not name %s", want)
		}
	}
}

// The dependabot command also acts on Scorecard code-scanning alerts under the same --apply
// and --apply-judged flags (main.go), so the README's dependabot section has to say so.
func TestReadmeDependabotSectionMentionsScorecardAlerts(t *testing.T) {
	raw, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}

	text := strings.ReplaceAll(string(raw), "\r\n", "\n")

	const heading = "## Dependabot: act on the alerts"

	_, rest, ok := strings.Cut(text, heading)
	if !ok {
		t.Fatalf("README has no %q section", heading)
	}

	section, _, _ := strings.Cut(rest, "\n## ")

	for _, want := range []string{"Scorecard", "code-scanning", "security_events", "--apply-judged"} {
		if !strings.Contains(section, want) {
			t.Errorf("README dependabot section does not mention %q, so --apply's effect on Scorecard code-scanning alerts is undocumented", want)
		}
	}
}
