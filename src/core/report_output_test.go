package core

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func tableOf(t *testing.T, r Report) string {
	t.Helper()

	var out bytes.Buffer
	if err := r.WriteTable(&out); err != nil {
		t.Fatal(err)
	}

	assertNoCommandLines(t, out.String())

	return out.String()
}

func fixableFinding(pkg, fix string) Finding {
	return Finding{
		Package: pkg, Version: "1.0", FixVersion: fix, Severity: "high", Verdict: VerdictShipped,
		Executed: UseUnknown, Reason: "shipped in production", Advisories: []Advisory{{ID: "GHSA-" + pkg, Severity: "high", Summary: pkg + " is vulnerable"}},
	}
}

func TestWriteTableNoFindingsIsOneLine(t *testing.T) {
	t.Setenv("COLUMNS", "")

	got := tableOf(t, Report{Project: "demo"})
	if want := "demo: no known advisories against locked packages\n"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}

	// The project name goes through cell: a hostile one cannot start a workflow command.
	got = tableOf(t, Report{Project: "::error::boom"})
	if want := ": :error::boom: no known advisories against locked packages\n"; got != want {
		t.Errorf("hostile name: got %q, want %q", got, want)
	}
}

func TestWriteTableHeaderCountsUpgrades(t *testing.T) {
	t.Setenv("COLUMNS", "")

	cases := []struct {
		name     string
		findings []Finding
		want     string
	}{
		{"one fixable", []Finding{fixableFinding("a", "2.0")},
			"demo: 1 advisory across 1 package - 1 upgrade fixes all of them"},
		{"two fixable", []Finding{fixableFinding("a", "2.0"), fixableFinding("b", "3.0")},
			"demo: 2 advisories across 2 packages - 2 upgrades fix all of them"},
		{"none fixable", []Finding{fixableFinding("a", ""), fixableFinding("b", "")},
			"demo: 2 advisories across 2 packages - no fixed versions yet"},
		{"two of three fixable", []Finding{fixableFinding("a", "2.0"), fixableFinding("b", "3.0"), fixableFinding("c", "")},
			"demo: 3 advisories across 3 packages - 2 upgrades fix 2; 1 has no fixed version yet"},
		{"one of three fixable", []Finding{fixableFinding("a", "2.0"), fixableFinding("b", ""), fixableFinding("c", "")},
			"demo: 3 advisories across 3 packages - 1 upgrade fixes 1; 2 have no fixed version yet"},
	}

	for _, c := range cases {
		first, _, _ := strings.Cut(tableOf(t, Report{Project: "demo", Findings: c.findings}), "\n")
		if first != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, first, c.want)
		}
	}
}

func TestWriteTableExactLayoutWithAndWithoutFixes(t *testing.T) {
	t.Setenv("COLUMNS", "")

	report := Report{Project: "demo", Findings: []Finding{
		{
			Package: "alpha", Version: "1.0", FixVersion: "1.2", Severity: "high", Verdict: VerdictReachable,
			DirectImport: true, Executed: UseUnknown, Reason: "imported by production code",
			Advisories: []Advisory{{ID: "GHSA-aaaa", Severity: "high", Summary: "alpha RCE"}},
		},
		{
			Package: "beta", Version: "22.10.3", Severity: "low", Verdict: VerdictShipped, Executed: UseUnknown,
			Reason:     "no fix published",
			Advisories: []Advisory{{ID: "GHSA-bbbb", Severity: "low", Summary: "beta leak"}},
		},
	}}

	want := "demo: 2 advisories across 2 packages - 1 upgrade fixes 1; 1 has no fixed version yet\n" +
		"\n" +
		"VERDICT    PACKAGE  VERSION  FIX  SEVERITY  ADVISORIES  IMPORTED\n" +
		"reachable  alpha    1.0      1.2  high      1           yes\n" +
		"shipped    beta     22.10.3  -    low       1           no\n" +
		"\n" +
		"alpha 1.0 - reachable\n" +
		"  imported by production code\n" +
		"  GHSA-aaaa: alpha RCE\n" +
		"\n" +
		"beta 22.10.3 - shipped\n" +
		"  no fix published\n" +
		"  GHSA-bbbb: beta leak\n"

	if got := tableOf(t, report); got != want {
		t.Errorf("layout changed:\n got:\n%s\nwant:\n%s", got, want)
	}
}

func headerColumns(t *testing.T, out string) []string {
	t.Helper()

	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "VERDICT") {
			return strings.Fields(line)
		}
	}

	t.Fatalf("no header line in %q", out)

	return nil
}

func TestWriteTableExecutedAndIntelColumnsOnlyWithEvidence(t *testing.T) {
	t.Setenv("COLUMNS", "")

	plain := fixableFinding("a", "2.0")

	covered := fixableFinding("b", "3.0")
	covered.Executed = UseNo

	kev := fixableFinding("c", "4.0")
	kev.KEV, kev.EPSS = true, 0.5

	epssOnly := fixableFinding("d", "5.0")
	epssOnly.EPSS = 0.07

	base := "VERDICT PACKAGE VERSION FIX SEVERITY ADVISORIES IMPORTED"

	cases := []struct {
		name     string
		findings []Finding
		header   string
	}{
		{"no evidence", []Finding{plain}, base},
		{"coverage on one finding adds EXECUTED", []Finding{plain, covered}, base + " EXECUTED"},
		{"KEV adds KEV and EPSS", []Finding{plain, kev}, base + " KEV EPSS"},
		{"EPSS alone adds KEV and EPSS", []Finding{plain, epssOnly}, base + " KEV EPSS"},
		{"both", []Finding{covered, kev}, base + " EXECUTED KEV EPSS"},
	}

	for _, c := range cases {
		out := tableOf(t, Report{Project: "demo", Findings: c.findings})
		if got := strings.Join(headerColumns(t, out), " "); got != c.header {
			t.Errorf("%s: header %q, want %q", c.name, got, c.header)
		}
	}

	// Cell values in the columns: the used-or-not verdict, the KEV bang and a two-decimal EPSS.
	out := tableOf(t, Report{Project: "demo", Findings: []Finding{covered, kev, plain}})

	rows := map[string][]string{}

	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		if len(f) == 10 && f[0] == "shipped" {
			rows[f[1]] = f
		}
	}

	if r := rows["b"]; r == nil || r[7] != "no" || r[8] != "-" || r[9] != "0.00" {
		t.Errorf("row b = %v, want EXECUTED no, KEV -, EPSS 0.00", r)
	}

	if r := rows["c"]; r == nil || r[7] != "unknown" || r[8] != "!" || r[9] != "0.50" {
		t.Errorf("row c = %v, want EXECUTED unknown, KEV !, EPSS 0.50", r)
	}
}

func TestWriteTableWrapsAndIndentsReasonLines(t *testing.T) {
	t.Setenv("COLUMNS", "50")

	long := "this reason is deliberately long so that it has to be wrapped onto several lines at the terminal width"

	f := fixableFinding("multi", "2.0")
	f.Reason = long
	f.Advisories = []Advisory{
		{ID: "GHSA-first", Severity: "high", Verdict: VerdictReachable, Reason: long},
		{ID: "GHSA-second", Severity: "medium", Verdict: VerdictShipped, Reason: "second one differs and is also long enough to need wrapping here"},
		{ID: "GHSA-ruled-out", Severity: "low", Verdict: VerdictNotShipped, Reason: "dev only"},
	}

	out := tableOf(t, Report{Project: "demo", Findings: []Finding{f}})

	_, reasons, ok := strings.Cut(out, "\nmulti 1.0 - shipped")
	if !ok {
		t.Fatalf("no reason block in %q", out)
	}

	if !strings.HasPrefix(reasons, " (3 advisories: 1 reachable, 1 shipped, 1 not-shipped)\n") {
		t.Errorf("heading counts wrong: %q", reasons)
	}

	lines := strings.Split(strings.TrimRight(reasons, "\n"), "\n")

	for _, line := range lines[1:] {
		if len(line) > 49 {
			t.Errorf("line is %d wide, want at most 49 (COLUMNS-1): %q", len(line), line)
		}

		if !strings.HasPrefix(line, "  ") {
			t.Errorf("reason line not indented: %q", line)
		}
	}

	joined := strings.Join(lines[1:], "\n")
	if strings.Count(joined, "\n") < 6 {
		t.Errorf("long reasons were not wrapped:\n%s", joined)
	}

	// The advisory whose reason equals the package's is folded into the final "advisories:"
	// line, as is the one already ruled out; the differing one gets its own indented block.
	for _, want := range []string{
		"  - GHSA-second (medium) shipped:\n      second one differs",
		"  advisories: GHSA-first, GHSA-ruled-out",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("reasons missing %q:\n%s", want, joined)
		}
	}

	if strings.Contains(joined, "- GHSA-first") || strings.Contains(joined, "- GHSA-ruled-out") {
		t.Errorf("an advisory with the package's reason, or ruled out, got its own block:\n%s", joined)
	}
}

func TestWriteTableKeepsTheOrderGiven(t *testing.T) {
	t.Setenv("COLUMNS", "")

	out := tableOf(t, Report{Project: "demo", Findings: []Finding{
		fixableFinding("zulu", "2"), fixableFinding("alpha", "2"), fixableFinding("mike", ""),
	}})

	var rows, blocks []string

	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)

		switch {
		case len(f) == 7 && f[0] == "shipped":
			rows = append(rows, f[1])
		case len(f) == 4 && f[1] == "1.0" && f[2] == "-":
			blocks = append(blocks, f[0])
		}
	}

	// Rows and then the reason blocks keep the order the report holds (not sorted by name).
	if got := strings.Join(rows, ","); got != "zulu,alpha,mike" {
		t.Errorf("table rows %q, want zulu,alpha,mike", got)
	}

	if got := strings.Join(blocks, ","); got != "zulu,alpha,mike" {
		t.Errorf("reason blocks %q, want zulu,alpha,mike", got)
	}
}

func TestWriteJSONKeepsTheKeysTheActionReads(t *testing.T) {
	report := Report{Project: "demo", Ecosystem: EcosystemNPM, Findings: []Finding{
		{
			Package: "left-pad", Version: "1.0.0", FixVersion: "1.3.0", Severity: "high", Verdict: VerdictReachable,
			Executed: UseYes, Reason: "imported", Advisories: []Advisory{{ID: "GHSA-1", Aliases: []string{"CVE-1"}, Severity: "high", Summary: "s", Fixed: "1.3.0"}},
		},
		{Package: "nofix", Version: "2.0.0", Severity: "low", Verdict: VerdictNotShipped, Executed: UseUnknown, Advisories: []Advisory{}},
	}}

	var out bytes.Buffer
	if err := report.WriteJSON(&out); err != nil {
		t.Fatal(err)
	}

	// The typed round trip keeps what the Action gates on.
	var back Report
	if err := json.Unmarshal(out.Bytes(), &back); err != nil {
		t.Fatal(err)
	}

	if back.Project != "demo" || back.Ecosystem != EcosystemNPM || len(back.Findings) != 2 {
		t.Fatalf("round trip lost the report: %+v", back)
	}

	g := back.Findings[0]
	if g.Package != "left-pad" || g.Version != "1.0.0" || g.FixVersion != "1.3.0" || g.Verdict != VerdictReachable ||
		g.Executed != UseYes || len(g.Advisories) != 1 || g.Advisories[0].Aliases[0] != "CVE-1" {
		t.Errorf("round trip changed finding: %+v", g)
	}

	// The raw key names are the Action's contract (action.yml: .findings[] | .verdict,
	// .package, .version, .fix_version): a rename breaks the gate without any Go test failing.
	var raw struct {
		Findings []map[string]any `json:"findings"`
	}

	if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}

	first := raw.Findings[0]
	for key, want := range map[string]string{
		"package": "left-pad", "version": "1.0.0", "fix_version": "1.3.0", "verdict": "reachable",
	} {
		if got, ok := first[key].(string); !ok || got != want {
			t.Errorf("findings[0].%s = %v (present %v), want %q", key, first[key], ok, want)
		}
	}

	// A finding with no fix has no fix_version key at all, which the Action's
	// `.fix_version // "none"` turns into "none".
	if _, ok := raw.Findings[1]["fix_version"]; ok {
		t.Errorf("fix_version present for an unfixed finding: %v", raw.Findings[1])
	}

	// The verdicts the Action's gate matches on are exactly these strings.
	for _, v := range []Verdict{VerdictReachable, VerdictShipped, VerdictNotExecuted} {
		if v != "reachable" && v != "shipped" && v != "not-executed" {
			t.Errorf("verdict %q is not one of the gate's words", v)
		}
	}

	if !strings.HasPrefix(out.String(), "{\n  \"project\": \"demo\"") {
		t.Errorf("JSON is not indented with project first: %.60q", out.String())
	}
}

func TestWriteJSONWithNoFindingsIsAGateableDocument(t *testing.T) {
	var out bytes.Buffer
	if err := (Report{Project: "demo"}).WriteJSON(&out); err != nil {
		t.Fatal(err)
	}

	var raw map[string]any
	if err := json.Unmarshal(out.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}

	// jq's `.findings[]?` iterates nothing over null or [], so either is fine for the Action,
	// but the key itself must be there and the project name must survive.
	if _, ok := raw["findings"]; !ok || raw["project"] != "demo" {
		t.Errorf("empty report JSON = %v", raw)
	}
}

// A hostile project name (see sanitize_test.go) goes through cell in the table; in JSON it is
// escaped by encoding/json, so it cannot add a line to the output.
func TestWriteJSONHostileProjectNameStaysOnOneLine(t *testing.T) {
	name := "x\n::error title=fake::boom\r::stop-commands::tok"

	var out bytes.Buffer
	if err := (Report{Project: cleanName(name)}).WriteJSON(&out); err != nil {
		t.Fatal(err)
	}

	assertNoCommandLines(t, out.String())

	var back Report
	if err := json.Unmarshal(out.Bytes(), &back); err != nil {
		t.Fatal(err)
	}

	if strings.ContainsAny(back.Project, "\r\n") {
		t.Errorf("project %q holds a line break", back.Project)
	}

	// Even uncleaned, the encoder escapes the newline rather than emitting it raw.
	out.Reset()

	if err := (Report{Project: name}).WriteJSON(&out); err != nil {
		t.Fatal(err)
	}

	assertNoCommandLines(t, out.String())
}
