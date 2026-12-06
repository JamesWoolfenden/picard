package core

import (
	"os"
	"strings"
	"testing"
)

// Without --coverage or --assess (the Action passes neither) triage returns reachable for any
// directly imported production Python or npm package (judgePackage), and for Go only when
// govulncheck reports the advisory does its call graph decide (judgeAdvisory); otherwise Go falls
// back to the same imported rule. action.yml and the README must say exactly that.
func TestActionFailOnDescribesWhatReachableMeans(t *testing.T) {
	raw, err := os.ReadFile("../../action.yml")
	if err != nil {
		t.Fatal(err)
	}

	text := strings.ReplaceAll(string(raw), "\r\n", "\n")

	_, rest, ok := strings.Cut(text, "\n  fail-on:\n")
	if !ok {
		t.Fatal("action.yml has no fail-on input")
	}

	block, _, _ := strings.Cut(rest, "\n  version:")

	if strings.Contains(block, "the build calls vulnerable code") {
		t.Errorf("action.yml fail-on still says reachable means the build calls vulnerable code: %q", block)
	}

	for _, want := range []string{"imported by the project", "not proof", "production dependency", "govulncheck", "otherwise"} {
		if !strings.Contains(block, want) {
			t.Errorf("action.yml fail-on description does not mention %q", want)
		}
	}

	// The imported rule comes first (it is the general one), then the Go exception.
	if strings.Index(block, "imported by the project") > strings.Index(block, "govulncheck") {
		t.Error("action.yml fail-on description does not state the imported rule before the Go govulncheck case")
	}

	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}

	rtext := strings.ReplaceAll(string(readme), "\r\n", "\n")

	_, afterStart, ok := strings.Cut(rtext, "The Action's `fail-on` input")
	if !ok {
		t.Fatal("README does not explain the Action's fail-on input")
	}

	para, _, _ := strings.Cut(afterStart, "\n\n")
	para = strings.ReplaceAll(para, "\n", " ")

	var goSentence, pySentence string

	for _, s := range strings.Split(para, ". ") {
		switch {
		case strings.Contains(s, "For Go"):
			goSentence = s
		case strings.Contains(s, "For Python"):
			pySentence = s
		}
	}

	if goSentence == "" || pySentence == "" {
		t.Fatalf("README paragraph does not give separate For Go and For Python sentences: %q", para)
	}

	for _, want := range []string{"govulncheck", "vulnerable function", "cannot run", "does not report", "falls back"} {
		if !strings.Contains(goSentence, want) {
			t.Errorf("README Go sentence does not mention %q: %q", want, goSentence)
		}
	}

	for _, want := range []string{"npm", "imported", "not proof"} {
		if !strings.Contains(pySentence, want) {
			t.Errorf("README Python and npm sentence does not mention %q: %q", want, pySentence)
		}
	}

	for _, bad := range []string{"called", "govulncheck"} {
		if strings.Contains(pySentence, bad) {
			t.Errorf("README Python and npm sentence must not say %q: %q", bad, pySentence)
		}
	}

	for _, want := range []string{"production dependency", "`not-shipped`", "transitively", "`shipped`"} {
		if !strings.Contains(para, want) {
			t.Errorf("README fail-on paragraph does not mention %q", want)
		}
	}
}
