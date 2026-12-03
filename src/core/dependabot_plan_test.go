package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

// planLock is a tiny npm lock whose one runtime dependency, left-pad, the fake OSV flags.
const planLock = `{"name":"app","lockfileVersion":3,"packages":{
 "":{"name":"app","dependencies":{"left-pad":"^1.0.0"}},
 "node_modules/left-pad":{"version":"1.0.0"}}}`

// planOSV flags left-pad with GHSA-lp and answers nothing else.
func planOSV(t *testing.T) *OSV {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			var body struct {
				Queries []osvQuery `json:"queries"`
			}

			_ = json.NewDecoder(r.Body).Decode(&body)

			results := make([]any, len(body.Queries))
			for i, q := range body.Queries {
				results[i] = map[string]any{}
				if q.Package.Name == "left-pad" {
					results[i] = map[string]any{"vulns": []any{map[string]string{"id": "GHSA-lp"}}}
				}
			}

			_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
		case "/v1/vulns/GHSA-lp":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":                "GHSA-lp",
				"aliases":           []string{"CVE-2026-0001"},
				"summary":           "pads too far",
				"database_specific": map[string]string{"severity": "HIGH"},
				"affected": []any{map[string]any{
					"package": map[string]string{"name": "left-pad", "ecosystem": "npm"},
					"ranges":  []any{map[string]any{"events": []map[string]string{{"introduced": "0"}, {"fixed": "1.0.1"}}}},
				}},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	return &OSV{BaseURL: server.URL, Client: server.Client()}
}

// planGitHub serves the given alerts, in order, as one page.
func planGitHub(t *testing.T, alerts ...map[string]any) *GitHub {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(alerts)
	}))
	t.Cleanup(server.Close)

	return &GitHub{BaseURL: server.URL, Token: "test-token", Client: server.Client()}
}

func planAlert(number int, manifest string) map[string]any {
	return alertJSON(number, "left-pad", "GHSA-lp", manifest)
}

func decisionFor(t *testing.T, decisions []AlertDecision, number int) AlertDecision {
	t.Helper()

	for _, d := range decisions {
		if d.Alert.Number == number {
			return d
		}
	}

	t.Fatalf("no decision for alert #%d in %+v", number, decisions)

	return AlertDecision{}
}

// Alerts on two lock files in different subdirectories are grouped per lock, each lock is
// scanned from its own directory (a/ imports left-pad, b/ does not, so the verdicts differ:
// reachable against shipped),
// and the decisions come back sorted by alert number whatever order GitHub listed them in.
func TestPlanDependabotScansEachLockFromItsOwnDirectory(t *testing.T) {
	root := t.TempDir()

	writeFiles(t, root, map[string]string{
		"a/package-lock.json": planLock,
		"a/src/index.js":      `import pad from 'left-pad';`,
		"b/package-lock.json": planLock,
		"b/src/index.js":      `console.log("no imports");`,
	})

	// Locks are visited in sorted order (a/ then b/), so without the final sort by number the
	// result would be [9 7 5], not [5 7 9].
	gh := planGitHub(t, planAlert(9, "a/package-lock.json"), planAlert(5, "b/package-lock.json"), planAlert(7, "a/package-lock.json"))

	decisions, err := PlanDependabot(gh, DependabotOptions{Repo: "o/r", Directory: root, Scan: Options{OSV: planOSV(t)}})
	if err != nil {
		t.Fatal(err)
	}

	var numbers []int
	for _, d := range decisions {
		numbers = append(numbers, d.Alert.Number)
	}

	if len(numbers) != 3 || numbers[0] != 5 || numbers[1] != 7 || numbers[2] != 9 {
		t.Fatalf("decision order = %v, want [5 7 9]", numbers)
	}

	a7, a9, b5 := decisionFor(t, decisions, 7), decisionFor(t, decisions, 9), decisionFor(t, decisions, 5)

	if a7.Action != ActionKeepOpen || a9.Action != ActionKeepOpen || a7.Verdict != a9.Verdict {
		t.Errorf("a/ alerts = %+v and %+v, want both kept open with one verdict (its code imports left-pad)", a7, a9)
	}

	if b5.Verdict == "" || b5.Verdict == a7.Verdict {
		t.Errorf("b/ alert = %+v, want a verdict unlike a/'s %q (b/ does not import left-pad)", b5, a7.Verdict)
	}
}

// A lock that cannot be scanned turns each of its alerts into a skip that says so, without
// failing the lock files that scan fine.
func TestPlanDependabotTurnsAScanFailureIntoSkips(t *testing.T) {
	root := t.TempDir()

	writeFiles(t, root, map[string]string{
		"good/package-lock.json": planLock,
		"good/src/index.js":      `import pad from 'left-pad';`,
		"bad/package-lock.json":  `{ this is not json`,
	})

	gh := planGitHub(t, planAlert(1, "bad/package-lock.json"), planAlert(2, "good/package-lock.json"), planAlert(3, "bad/package-lock.json"))

	decisions, err := PlanDependabot(gh, DependabotOptions{Repo: "o/r", Directory: root, Scan: Options{OSV: planOSV(t)}})
	if err != nil {
		t.Fatalf("one bad lock must not fail the plan: %v", err)
	}

	for _, number := range []int{1, 3} {
		d := decisionFor(t, decisions, number)
		if d.Action != ActionSkip || !strings.HasPrefix(d.Reason, "scan failed: ") {
			t.Errorf("alert #%d = %+v, want a skip with reason prefix %q", number, d, "scan failed: ")
		}
	}

	if good := decisionFor(t, decisions, 2); good.Action != ActionKeepOpen {
		t.Errorf("alert #2 = %+v, want the good lock still scanned and kept open", good)
	}
}

// An alert whose manifest has no lock picard reads is skipped with the reason for that
// manifest, and never reaches a scan.
func TestPlanDependabotSkipsAlertsWithNoResolvableLock(t *testing.T) {
	root := t.TempDir()

	writeFiles(t, root, map[string]string{"c/Gemfile.lock": "x", "d/package.json": "{}"})

	gh := planGitHub(t, planAlert(1, "c/Gemfile.lock"), planAlert(2, "d/package.json"))

	decisions, err := PlanDependabot(gh, DependabotOptions{Repo: "o/r", Directory: root, Scan: Options{OSV: planOSV(t)}})
	if err != nil {
		t.Fatal(err)
	}

	gem, pkg := decisionFor(t, decisions, 1), decisionFor(t, decisions, 2)

	if gem.Action != ActionSkip || !strings.Contains(gem.Reason, "this alert is on c/Gemfile.lock") {
		t.Errorf("Gemfile.lock alert = %+v, want a skip naming the manifest", gem)
	}

	if pkg.Action != ActionSkip || !strings.Contains(pkg.Reason, "no lock file beside d/package.json") {
		t.Errorf("package.json alert = %+v, want a skip about the missing lock", pkg)
	}
}

// planPyLock is a uv.lock whose one runtime dependency is also called left-pad, so the fake
// OSV flags it too.
const planPyLock = `version = 1
requires-python = ">=3.12"

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }
dependencies = [{ name = "left-pad" }]

[[package]]
name = "left-pad"
version = "1.0.0"
source = { registry = "https://pypi.org/simple" }
`

// planCoverage is a coverage.py report in which nothing under site-packages ran.
const planCoverage = `{"files":{}}`

// A mixed repo given --coverage: the Python lock is read with the coverage report, while the
// npm and Go locks - which Scan refuses a coverage report for - are scanned without it
// instead of every alert on them turning into a "scan failed" skip.
func TestPlanDependabotCoverageAppliesOnlyToLocksThatSupportIt(t *testing.T) {
	root := t.TempDir()

	writeFiles(t, root, map[string]string{
		"py/uv.lock":            planPyLock,
		"web/package-lock.json": planLock,
		"web/src/index.js":      `import pad from 'left-pad';`,
		"cov.json":              planCoverage,
	})

	gh := planGitHub(t, planAlert(1, "py/uv.lock"), planAlert(2, "web/package-lock.json"))

	decisions, err := PlanDependabot(gh, DependabotOptions{
		Repo: "o/r", Directory: root,
		Scan: Options{OSV: planOSV(t), Coverage: filepath.Join(root, "cov.json")},
	})
	if err != nil {
		t.Fatal(err)
	}

	npm := decisionFor(t, decisions, 2)
	if npm.Action != ActionKeepOpen || npm.Verdict != VerdictReachable || strings.HasPrefix(npm.Reason, "scan failed") {
		t.Errorf("npm alert = %+v, want a real verdict (reachable, kept open), not a coverage skip", npm)
	}

	py := decisionFor(t, decisions, 1)
	if py.Verdict != VerdictNotExecuted {
		t.Errorf("python alert = %+v, want not-executed: the coverage report must still be used for the Python lock", py)
	}
}

// opts.LockFile replaces the lock for every alert, including ones whose own manifest has no
// lock; the scan still runs from the alert's manifest directory.
func TestPlanDependabotLockFileOverrideReplacesEveryManifestsLock(t *testing.T) {
	root := t.TempDir()

	writeFiles(t, root, map[string]string{
		"old/package-lock.json": planLock,
		"a/src/index.js":        `import pad from 'left-pad';`,
	})

	gh := planGitHub(t, planAlert(1, "a/Gemfile.lock"))

	decisions, err := PlanDependabot(gh, DependabotOptions{
		Repo: "o/r", Directory: root, State: "fixed",
		LockFile: filepath.Join(root, "old", "package-lock.json"),
		Scan:     Options{OSV: planOSV(t)},
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(decisions) != 1 || decisions[0].Action != ActionKeepOpen || decisions[0].Verdict == "" {
		t.Fatalf("decisions = %+v, want the Gemfile.lock alert scanned against the override lock", decisions)
	}

	// Without the override the same alert has no lock and is skipped.
	plain, err := PlanDependabot(gh, DependabotOptions{Repo: "o/r", Directory: root, Scan: Options{OSV: planOSV(t)}})
	if err != nil {
		t.Fatal(err)
	}

	if len(plain) != 1 || plain[0].Action != ActionSkip {
		t.Errorf("without the override = %+v, want a skip", plain)
	}
}
