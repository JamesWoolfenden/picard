package core

import (
	"os"
	"strings"
	"testing"
)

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
