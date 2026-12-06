package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode"
)

// readWarnings reads a picard.yaml with the given text and returns the deployment and the
// warning messages logged while reading it.
func readWarnings(t *testing.T, text string) (*Deployment, []string) {
	t.Helper()

	buf := captureLog(t)
	path := filepath.Join(t.TempDir(), "picard.yaml")

	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	d, err := ReadDeployment(path)
	if err != nil {
		t.Fatalf("ReadDeployment: %v", err)
	}

	var msgs []string

	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}

		var rec struct {
			Level   string `json:"level"`
			Message string `json:"message"`
		}

		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("log line is not JSON: %q", line)
		}

		if rec.Level != "warn" {
			t.Errorf("unexpected %s log: %s", rec.Level, rec.Message)
		}

		msgs = append(msgs, rec.Message)
	}

	return d, msgs
}

func TestMisspeltKeyWarnsWithSuggestionAndKeepsValidFacts(t *testing.T) {
	d, msgs := readWarnings(t, "platform: linux\nshared-host: true\n")

	if d.Platform != "linux" || d.SharedHost != nil {
		t.Errorf("decode changed: platform %q, shared_host %v (the typo must stay ignored)", d.Platform, d.SharedHost)
	}

	if len(msgs) != 1 {
		t.Fatalf("want one warning, got %d: %q", len(msgs), msgs)
	}

	for _, want := range []string{"picard.yaml", `"shared-host"`, `did you mean "shared_host"?`} {
		if !strings.Contains(msgs[0], want) {
			t.Errorf("warning %q lacks %q", msgs[0], want)
		}
	}
}

func TestSeveralTyposWarnOncePerFile(t *testing.T) {
	_, msgs := readWarnings(t, "outbound-tls: true\nunstrusted_input:\n  - x\nplatform: linux\n")

	if len(msgs) != 1 {
		t.Fatalf("want one warning for the file, got %d: %q", len(msgs), msgs)
	}

	for _, want := range []string{`"outbound-tls"`, `did you mean "outbound_tls"?`, `"unstrusted_input"`, `did you mean "untrusted_input"?`} {
		if !strings.Contains(msgs[0], want) {
			t.Errorf("warning %q lacks %q", msgs[0], want)
		}
	}
}

func TestUnknownKeyListIsCapped(t *testing.T) {
	var b strings.Builder

	for _, c := range "abcdefghijklmnopqrstuvwxyz" {
		b.WriteString("zz" + string(c) + string(c) + string(c) + ": 1\n")
	}

	_, msgs := readWarnings(t, b.String())

	if len(msgs) != 1 || !strings.Contains(msgs[0], "and 16 more") {
		t.Errorf("want one warning ending in 'and 16 more', got %q", msgs)
	}
}

func TestUnknownKeyIsScrubbedAndCapped(t *testing.T) {
	long := strings.Repeat("k", 500)
	_, msgs := readWarnings(t, `"evil\n::error::x\e[31m": 1`+"\n"+long+": 2\n")

	if len(msgs) != 1 {
		t.Fatalf("want one warning, got %q", msgs)
	}

	for _, r := range msgs[0] {
		if unicode.IsControl(r) {
			t.Errorf("warning holds control character %U: %q", r, msgs[0])
		}
	}

	if !strings.Contains(msgs[0], "evil ::error::x") {
		t.Errorf("scrubbed key missing from %q", msgs[0])
	}

	if strings.Contains(msgs[0], long) || len(msgs[0]) > 400 {
		t.Errorf("a %d-rune key was not capped: %d bytes logged", len(long), len(msgs[0]))
	}
}

func TestKnownKeysAndEmptyFileLogNothing(t *testing.T) {
	full := "platform: linux\ncontainer: true\nshared_host: false\noutbound_tls: true\nexposed: [a]\nuntrusted_input: [b]\nnotes: n\n" +
		"decisions:\n  - dependency: x\n    decision: keep\n    date: 2026-01-01\n    reason: r\n    baseline:\n      packages: 1\n      recent_severe: 0\n"

	for name, text := range map[string]string{"known keys only": full, "empty file": "", "comment only": "# nothing\n"} {
		if _, msgs := readWarnings(t, text); len(msgs) != 0 {
			t.Errorf("%s: logged %q", name, msgs)
		}
	}
}

func TestMisspeltNestedKeyIsNamedWithItsPath(t *testing.T) {
	d, msgs := readWarnings(t, "decisions:\n  - dependency: x\n    decision: keep\n    date: 2026-01-01\n    reason: r\n    revisit-when: later\n    baseline:\n      recent-severe: 1\n")

	if len(d.Decisions) != 1 || d.Decisions[0].Reason != "r" {
		t.Fatalf("decisions decoded wrongly: %+v", d.Decisions)
	}

	if len(msgs) != 1 || !strings.Contains(msgs[0], `"decisions.revisit-when"`) || !strings.Contains(msgs[0], `"decisions.baseline.recent-severe"`) {
		t.Errorf("want one warning naming both nested keys, got %q", msgs)
	}

	// a top-level fact nested under decisions is unknown there, not silently accepted
	_, msgs = readWarnings(t, "decisions:\n  - dependency: x\n    decision: keep\n    date: 2026-01-01\n    reason: r\n    shared_host: true\n")

	if len(msgs) != 1 || !strings.Contains(msgs[0], `"decisions.shared_host"`) {
		t.Errorf("a fact placed inside a decision should be flagged, got %q", msgs)
	}
}
