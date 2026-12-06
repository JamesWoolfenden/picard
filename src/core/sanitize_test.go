package core

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeNPMLockNamed writes a package-lock.json whose name field is name (JSON-escaped, so
// it may hold a newline) and returns its path.
func writeNPMLockNamed(t *testing.T, name string) string {
	t.Helper()

	quoted, err := json.Marshal(name)
	if err != nil {
		t.Fatal(err)
	}

	dir := t.TempDir()
	path := filepath.Join(dir, "package-lock.json")
	body := `{"name": ` + string(quoted) + `, "lockfileVersion": 3, "packages": {"": {"name": ` + string(quoted) +
		`, "dependencies": {"left-pad": "1.0.0"}}, "node_modules/left-pad": {"version": "1.0.0"}}}`

	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}

	return path
}

// assertNoCommandLines fails if any output line starts with "::" (a GitHub Actions
// workflow command) or the output holds a carriage return or any control byte other
// than the line feeds picard itself writes.
func assertNoCommandLines(t *testing.T, out string) {
	t.Helper()

	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "::") {
			t.Errorf("output line starts with :: and would run as a workflow command: %q", line)
		}
	}

	for _, b := range []byte(out) {
		if b < 0x20 && b != '\n' && b != '\t' || b == 0x7f {
			t.Errorf("output holds control byte %#x: %q", b, out)

			break
		}
	}
}

func TestHostileProjectNameCannotStartAWorkflowCommand(t *testing.T) {
	hostile := []string{
		"x\n::error title=fake::boom",
		"::error::boom",
		"x\r::stop-commands::token",
		"red\x1b[31m\x1b]0;title\x07name\u0085more end",
		"::add-mask::secret\n::set-env name=A::b",
	}

	for _, name := range hostile {
		lock, err := ReadNPMLock(writeNPMLockNamed(t, name))
		if err != nil {
			t.Fatal(err)
		}

		for _, findings := range [][]Finding{
			nil,
			{{Package: "left-pad", Version: "1.0.0", Severity: "high", Advisories: []Advisory{{ID: "GHSA-1", Severity: "high"}}}},
		} {
			var out bytes.Buffer

			report := Report{Project: lock.Project, Ecosystem: lock.Ecosystem, Findings: findings}
			if err := report.WriteTable(&out); err != nil {
				t.Fatal(err)
			}

			assertNoCommandLines(t, out.String())

			if strings.Contains(lock.Project, "\n") || strings.Contains(lock.Project, "\r") {
				t.Errorf("project name %q still holds a line break", lock.Project)
			}
		}
	}
}

func TestHostilePackageAndVersionCannotStartAWorkflowCommand(t *testing.T) {
	report := Report{
		Project: "demo",
		Findings: []Finding{{
			Package: "::error::pkg\n::stop-commands::tok", Version: "1\r::warning::v", Severity: "high",
			Reason: "see\n::error::reason", Advisories: []Advisory{{ID: "GHSA-1", Severity: "high", Summary: "s\n::error::sum"}},
		}},
	}

	var out bytes.Buffer
	if err := report.WriteTable(&out); err != nil {
		t.Fatal(err)
	}

	assertNoCommandLines(t, out.String())
}

func TestVeryLongProjectNameIsTruncated(t *testing.T) {
	lock, err := ReadNPMLock(writeNPMLockNamed(t, strings.Repeat("a", 5000)))
	if err != nil {
		t.Fatal(err)
	}

	if n := len([]rune(lock.Project)); n > maxNameRunes+1 {
		t.Errorf("project name is %d runes, want at most %d", n, maxNameRunes+1)
	}
}

func TestOrdinaryProjectNameIsPrintedUnchanged(t *testing.T) {
	for _, name := range []string{"demo-ui", "@scope/kit", "a:b::c", "github.com/me/mod"} {
		lock, err := ReadNPMLock(writeNPMLockNamed(t, name))
		if err != nil {
			t.Fatal(err)
		}

		if lock.Project != name {
			t.Errorf("project = %q, want %q", lock.Project, name)
		}

		var out bytes.Buffer
		if err := (Report{Project: lock.Project}).WriteTable(&out); err != nil {
			t.Fatal(err)
		}

		if want := name + ": no known advisories against locked packages\n"; out.String() != want {
			t.Errorf("output = %q, want %q", out.String(), want)
		}
	}
}

func TestGoModuleNameIsSanitisedToo(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "go.mod")

	if err := os.WriteFile(path, []byte("module \"::error::boom\"\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	lock, err := ReadGoMod(path, dir)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer
	if err := (Report{Project: lock.Project}).WriteTable(&out); err != nil {
		t.Fatal(err)
	}

	assertNoCommandLines(t, out.String())

	if !strings.Contains(out.String(), "boom") {
		t.Errorf("module name vanished: %q", out.String())
	}
}

func TestSurfaceTableCannotStartAWorkflowCommand(t *testing.T) {
	report := SurfaceReport{Project: "::error::proj", Ecosystem: EcosystemNPM, Entries: []Surface{{Dependency: "::error::dep\n::x"}}}

	var out bytes.Buffer
	if err := report.WriteTable(&out, true); err != nil {
		t.Fatal(err)
	}

	assertNoCommandLines(t, out.String())
}
