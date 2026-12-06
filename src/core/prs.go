package core

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"text/tabwriter"
)

// What a Dependabot PR does, from the advisories its lock change removes and adds.
const (
	PRFixesShipped = "fixes-shipped" // removes an advisory against something that ships
	PRFixesDevOnly = "fixes-dev-only"
	PRFixesNothing = "fixes-nothing"
	PRAddsAdvisory = "adds-advisory" // the new versions have advisories the old didn't
	// PRNoInstallChange: a manifest change that can't change what's installed - a floor
	// raised in an unpinned requirements file (resolution already picks the newest), or a
	// manifest whose lock the PR leaves as it was.
	PRNoInstallChange = "no-install-change"
	// PRBaseImage: only Dockerfiles change - a base image tag or digest. What it brings in is
	// the image's OS packages, which picard has no advisory data for (the Go standard library
	// of a golang builder image is the exception, and is classed like a dependency).
	PRBaseImage = "base-image"
	PRUnknown   = "unknown" // changes nothing picard can read
)

// PRAdvisory is an advisory a PR removes or adds, with its verdict in the version that
// has it.
type PRAdvisory struct {
	Package  string  `json:"package"`
	Version  string  `json:"version"`
	ID       string  `json:"id"`
	Summary  string  `json:"summary"`
	Severity string  `json:"severity"`
	Verdict  Verdict `json:"verdict"`
}

// PRTriage is picard's reading of one Dependabot PR - facts only: whether it's safe to
// merge (breaking changes, release notes) is left to whoever reviews it.
type PRTriage struct {
	Number int    `json:"number"`
	Title  string `json:"title"`
	URL    string `json:"url"`
	// Package, From and To are parsed from the title (a grouped PR's title names no
	// versions, so they stay empty).
	Package string `json:"package"`
	From    string `json:"from"`
	To      string `json:"to"`
	// Major is whether anything moved major version: from the title's versions, or from the
	// lock diff (MajorChanges lists each package, "name 2.70.4 → 3.1.1"). It's omitted when
	// neither could be read - unknown is not the same as false.
	Major        *bool    `json:"major,omitempty"`
	MajorChanges []string `json:"major_changes,omitempty"`
	// Files the PR changes; Locks the ones picard compared.
	Files []string `json:"files"`
	Locks []string `json:"locks"`
	// CI is the head commit's checks: passing, failing, pending or none.
	CI      string       `json:"ci"`
	Class   string       `json:"class"`
	Reason  string       `json:"reason"`
	Removes []PRAdvisory `json:"removes,omitempty"`
	Adds    []PRAdvisory `json:"adds,omitempty"`
}

// prTitleRe matches a single-package Dependabot title, with or without the commit-style
// prefix its commit-message-prefix setting adds ("chore(deps): bump x from 1 to 2").
// Grouped titles ("bump the minor-and-patch group", "bump a, b and c") carry no versions.
var prTitleRe = regexp.MustCompile(`(?i)^(?:[\w-]+(?:\([^)]*\))?!?:\s*)?(?:bump|update) (\S+)(?: requirement)? from (\S+) to (\S+)`)

// TriagePRs reads each Dependabot PR: which lock files it changes, and - scanning the lock
// at the PR's base and head - which advisories it removes or adds.
func TriagePRs(gh *GitHub, repo, dir string, prs []PullRequest, scan Options) ([]PRTriage, error) {
	repoPath, err := githubRepoPath(repo)
	if err != nil {
		return nil, err
	}

	api := fmt.Sprintf("%s/repos/%s", gh.BaseURL, repoPath)

	// Every scan is lock facts only - no coverage, no assessment.
	scan.Coverage, scan.Assessor = "", nil

	out := make([]PRTriage, 0, len(prs))

	for _, pr := range prs {
		t := PRTriage{Number: pr.Number, Title: pr.Title, URL: fmt.Sprintf("https://github.com/%s/pull/%d", repo, pr.Number)}

		if m := prTitleRe.FindStringSubmatch(pr.Title); m != nil {
			t.Package, t.From, t.To = m[1], m[2], m[3]
			if isVersion(t.From) && isVersion(t.To) {
				major := majorOf(t.From) != majorOf(t.To)
				t.Major = &major
			}
		}

		type prFile struct {
			Filename string `json:"filename"`
		}

		files, err := getAll[prFile](gh, fmt.Sprintf("%s/pulls/%d/files?per_page=100", api, pr.Number))
		if err != nil {
			return nil, err
		}

		for _, f := range files {
			t.Files = append(t.Files, f.Filename)
		}

		t.CI = gh.checks(api, pr.Head.SHA)

		if err := t.compare(gh, api, dir, pr, scan); err != nil {
			t.Class, t.Reason = PRUnknown, "scan failed: "+err.Error()
		}

		out = append(out, t)
	}

	return out, nil
}

// compare scans each lock the PR changes, at its base and head, and classifies the PR.
func (t *PRTriage) compare(gh *GitHub, api, dir string, pr PullRequest, scan Options) error {
	locks, unread, stale := prLocks(dir, t.Files)
	t.Locks = locks

	if len(locks) == 0 {
		switch {
		case len(unread) == 0:
			t.Class = PRNoInstallChange
			t.Reason = "changes " + strings.Join(stale, ", ") + " but not the lock beside it, so what's installed doesn't change"
		case len(stale) == 0 && floorsOnly(t, unread):
			t.Class = PRNoInstallChange
			t.Reason = "raises a >= floor in " + strings.Join(unread, ", ") +
				", which isn't pinned: builds already install the newest, so nothing installed changes"
		case len(stale) == 0 && dockerfilesOnly(unread):
			t.dockerImage(scan)
		default:
			t.Class = PRUnknown
			t.Reason = "changes " + strings.Join(append(unread, stale...), ", ") + " - no lock file picard can compare"
		}

		return nil
	}

	unread = append(unread, stale...)

	for _, lock := range locks {
		before, err := scanAt(gh, api, dir, lock, pr.Base.SHA, scan)
		if err != nil {
			return err
		}

		after, err := scanAt(gh, api, dir, lock, pr.Head.SHA, scan)
		if err != nil {
			return err
		}

		t.Removes = append(t.Removes, advisoryDiff(before, after)...)
		t.Adds = append(t.Adds, advisoryDiff(after, before)...)
		t.MajorChanges = append(t.MajorChanges, majorChanges(before.Versions, after.Versions)...)
	}

	// The locks were read, so a major change anywhere in them is a fact, and none is a
	// negative: that settles a PR whose title named no versions.
	switch {
	case len(t.MajorChanges) > 0:
		major := true
		t.Major = &major
	case t.Major == nil:
		major := false
		t.Major = &major
	}

	shipped := 0

	for _, a := range t.Removes {
		if a.Verdict != VerdictNotShipped {
			shipped++
		}
	}

	switch {
	case len(t.Adds) > 0:
		t.Class = PRAddsAdvisory
		t.Reason = fmt.Sprintf("the new versions have %s the old ones didn't", plural(len(t.Adds), "advisory"))
	case shipped > 0:
		t.Class = PRFixesShipped
		t.Reason = fmt.Sprintf("removes %s against shipped packages: %s", plural(shipped, "advisory"), describeRemoved(t.Removes, true))
	case len(t.Removes) > 0:
		t.Class = PRFixesDevOnly
		t.Reason = "removes only advisories against packages that don't ship: " + describeRemoved(t.Removes, false)
	default:
		t.Class = PRFixesNothing
		t.Reason = "a routine bump: removes no known advisory"
	}

	if len(unread) > 0 {
		t.Reason += " (also changes " + strings.Join(unread, ", ") + ", not compared)"
	}

	return nil
}

// dockerfilesOnly: every file is a Dockerfile or Containerfile (Dockerfile.prod, app.dockerfile).
func dockerfilesOnly(files []string) bool {
	for _, f := range files {
		b := strings.ToLower(path.Base(f))
		if !strings.HasPrefix(b, "dockerfile") && !strings.HasPrefix(b, "containerfile") && !strings.HasSuffix(b, ".dockerfile") {
			return false
		}
	}

	return len(files) > 0
}

// dockerImage classifies a PR that only changes Dockerfiles. A golang image carries the Go
// standard library into whatever it builds, so the advisories fixed between its two Go
// versions are looked up like any dependency's; any other image is classed base-image, with
// a reason that says what picard couldn't check.
func (t *PRTriage) dockerImage(scan Options) {
	files := strings.Join(t.Files, ", ")
	t.Class = PRBaseImage

	if t.Package == "golang" {
		from, to := goImageVersion(t.From), goImageVersion(t.To)
		if from != "" && to != "" && from != to {
			if t.goImageAdvisories(scan, from, to) {
				return
			}
		}
	}

	switch {
	case strings.Contains(t.From, ".") || strings.Contains(t.To, "."):
		t.Reason = fmt.Sprintf("bumps the %s base image tag (%s → %s) in %s; picard has no advisory data for the image's OS packages", t.Package, t.From, t.To, files)
	case t.Package != "":
		t.Reason = fmt.Sprintf("bumps the %s base image digest in %s; the tag is unchanged, so this picks up rebuilt OS packages - picard has no advisory data for them", t.Package, files)
	default:
		t.Reason = "changes " + files + " - a base image picard has no advisory data for"
	}
}

// goImageVersion is the Go version in a golang image tag ("1.27.3-alpine3.24" -> "1.27.3"),
// or "" when the tag isn't one.
func goImageVersion(tag string) string {
	v, _, _ := strings.Cut(tag, "-")
	if !isVersion(v) || strings.Count(v, ".") != 2 {
		return ""
	}

	return v
}

// goImageAdvisories compares the standard library's advisories at two Go versions and sets
// the PR's class from them; false when OSV couldn't be asked.
func (t *PRTriage) goImageAdvisories(scan Options, from, to string) bool {
	osv := scan.OSV
	if osv == nil {
		osv = NewOSV()
	}

	at := func(version string) ([]Advisory, error) {
		std := &Package{Name: GoStdlib, Version: version, Variants: []Variant{{Version: version}}}
		found, err := osv.Query(EcosystemGo, []*Package{std})

		return found[GoStdlib], err
	}

	was, err1 := at(from)
	now, err2 := at(to)

	if err1 != nil || err2 != nil {
		return false
	}

	diff := func(a, b []Advisory) []PRAdvisory {
		have := map[string]bool{}
		for _, adv := range b {
			have[adv.ID] = true
		}

		var out []PRAdvisory

		for _, adv := range a {
			if !have[adv.ID] {
				out = append(out, PRAdvisory{Package: GoStdlib, Version: from, ID: adv.ID, Summary: adv.Summary, Severity: adv.Severity})
			}
		}

		return out
	}

	t.Removes = diff(was, now)
	t.Adds = diff(now, was)

	for i := range t.Adds {
		t.Adds[i].Version = to
	}

	const caveat = " (Go standard library, compiled into what the builder stage builds; whether the code reaches it isn't checked)"

	switch {
	case len(t.Adds) > 0:
		t.Class = PRAddsAdvisory
		t.Reason = fmt.Sprintf("Go %s has %s Go %s didn't%s", to, plural(len(t.Adds), "advisory"), from, caveat)
	case len(t.Removes) > 0:
		t.Class = PRFixesShipped
		t.Reason = fmt.Sprintf("Go %s → %s removes %s: %s%s", from, to, plural(len(t.Removes), "advisory"), describeRemoved(t.Removes, false), caveat)
	default:
		t.Class = PRFixesNothing
		t.Reason = fmt.Sprintf("Go %s → %s removes no known standard library advisory (the image's OS packages aren't checked)", from, to)
	}

	return true
}

// majorChanges lists the packages whose installed major version differs between two locks
// ("name 2.70.4 → 3.1.1"). A package only in one lock (added or removed) is not a bump.
func majorChanges(before, after map[string][]string) []string {
	majors := func(versions []string) map[string]bool {
		out := map[string]bool{}

		for _, v := range versions {
			out[majorOf(v)] = true
		}

		return out
	}

	var out []string

	for name, was := range before {
		now, ok := after[name]
		if !ok {
			continue
		}

		wasMajors, nowMajors := majors(was), majors(now)
		gained, lost := false, false

		for m := range nowMajors {
			if !wasMajors[m] {
				gained = true
			}
		}

		for m := range wasMajors {
			if !nowMajors[m] {
				lost = true
			}
		}

		if gained && lost {
			out = append(out, fmt.Sprintf("%s %s → %s", name, strings.Join(was, ","), strings.Join(now, ",")))
		}
	}

	sort.Strings(out)

	return out
}

// prLocks maps the files a PR changes to the locks picard can compare (repo-relative), and
// the changed files it can't read.
// stale are manifests changed while the lock beside them isn't, so nothing installed changes.
func prLocks(dir string, files []string) (locks, unread, stale []string) {
	for _, f := range files {
		switch path.Base(f) {
		case "uv.lock", "package-lock.json", "go.mod", "Pipfile.lock", "yarn.lock":
			locks = append(locks, f)
		case "go.sum": // compared through go.mod, which a Go dependency PR always changes
			if !containsFile(files, path.Join(path.Dir(f), "go.mod")) {
				unread = append(unread, f)
			}
		case "pyproject.toml", "package.json", "Pipfile":
			candidates := map[string][]string{
				"pyproject.toml": {"uv.lock"},
				"package.json":   {"package-lock.json", "yarn.lock"},
				"Pipfile":        {"Pipfile.lock"},
			}[path.Base(f)]

			changed, exists := false, false

			for _, name := range candidates {
				lock := path.Join(path.Dir(f), name)
				changed = changed || containsFile(files, lock)
				exists = exists || Exists(filepath.Join(dir, filepath.FromSlash(lock)))
			}

			switch {
			case changed: // compared through the lock
			case exists:
				stale = append(stale, f)
			default:
				unread = append(unread, f)
			}
		default:
			unread = append(unread, f)
		}
	}

	sort.Strings(locks)

	return locks, unread, stale
}

func containsFile(files []string, want string) bool {
	for _, f := range files {
		if f == want {
			return true
		}
	}

	return false
}

// floorsOnly: the PR raises a >= floor ("from >=1.13.0 to >=2.3.0") and only touches
// requirements files.
func floorsOnly(t *PRTriage, files []string) bool {
	if !strings.HasPrefix(t.From, ">=") || !strings.HasPrefix(t.To, ">=") {
		return false
	}

	for _, f := range files {
		if !strings.HasPrefix(path.Base(f), "requirements") {
			return false
		}
	}

	return true
}

// scanAt scans a lock as it is at a commit, against the checkout's code for imports.
func scanAt(gh *GitHub, api, dir, lock, sha string, scan Options) (*Report, error) {
	body, err := gh.raw(fmt.Sprintf("%s/contents/%s?ref=%s", api, lock, sha))
	if err != nil {
		return nil, err
	}

	tmp, err := os.MkdirTemp("", "picard-pr-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	// Same file name: scan picks the lock format from it.
	file := filepath.Join(tmp, path.Base(lock))
	if err := os.WriteFile(file, body, 0o600); err != nil {
		return nil, err
	}

	// A yarn.lock doesn't say which dependencies are runtime or dev: that's the package.json
	// beside it, as it was at this commit.
	if path.Base(lock) == "yarn.lock" {
		if manifest, err := gh.raw(fmt.Sprintf("%s/contents/%s?ref=%s", api, path.Join(path.Dir(lock), "package.json"), sha)); err == nil {
			if err := os.WriteFile(filepath.Join(tmp, "package.json"), manifest, 0o600); err != nil {
				return nil, err
			}
		}
	}

	scan.LockFile = file
	scan.Directory = filepath.Join(dir, filepath.FromSlash(path.Dir(lock)))

	return Scan(scan)
}

// advisoryDiff is the advisories in a that b doesn't have (by package and id).
func advisoryDiff(a, b *Report) []PRAdvisory {
	have := map[string]bool{}

	for _, f := range b.Findings {
		for _, adv := range f.Advisories {
			have[f.Package+"\x00"+adv.ID] = true
		}
	}

	var out []PRAdvisory

	for _, f := range a.Findings {
		for _, adv := range f.Advisories {
			if have[f.Package+"\x00"+adv.ID] {
				continue
			}

			out = append(out, PRAdvisory{
				Package: f.Package, Version: f.Version, ID: adv.ID, Summary: adv.Summary,
				Severity: adv.Severity, Verdict: adv.Verdict,
			})
		}
	}

	return out
}

func describeRemoved(advs []PRAdvisory, shippedOnly bool) string {
	var parts []string

	for _, a := range advs {
		if shippedOnly && a.Verdict == VerdictNotShipped {
			continue
		}

		parts = append(parts, fmt.Sprintf("%s %s %s (%s)", a.Package, a.Version, a.ID, a.Severity))
	}

	return strings.Join(parts, ", ")
}

// isVersion reports whether v starts like a version number, so a digest bump (from `d200d2d`
// to `fa3d596`) is not mistaken for a major one.
func isVersion(v string) bool {
	v = strings.TrimLeft(v, "=<>~^!v ")

	return v != "" && v[0] >= '0' && v[0] <= '9'
}

// majorOf is a version's major component, ignoring requirement operators (>=1.13.0 -> 1).
func majorOf(v string) string {
	v = strings.TrimLeft(v, "=<>~^!v ")
	if i := strings.IndexAny(v, ".,"); i >= 0 {
		return v[:i]
	}

	return v
}

// maxCheckPages caps how many pages of 100 check runs checks reads, so a total_count the server
// never satisfies cannot loop for ever. Hitting it with runs still unread gives "unknown".
const maxCheckPages = 10

// checks summarizes a commit's check runs: passing, failing, pending, none or unknown. It reads
// every page up to total_count; a failing run on any page wins, and if fewer runs than total_count
// could be read (an error, an empty page, or the page cap) and none failed, the answer is
// "unknown" rather than a "passing" or "pending" that unread runs could contradict. A completed
// run counts as passing only for success, neutral or skipped; any other conclusion (action_required,
// startup_failure, stale, a null or a value GitHub adds later) means the checks did not pass.
func (g *GitHub) checks(api, sha string) string {
	if sha == "" {
		return "unknown"
	}

	result, read := "passing", 0

	for page := 1; page <= maxCheckPages; page++ {
		var runs struct {
			TotalCount int `json:"total_count"`
			CheckRuns  []struct {
				Status     string `json:"status"`
				Conclusion string `json:"conclusion"`
			} `json:"check_runs"`
		}

		if g.getJSON(fmt.Sprintf("%s/commits/%s/check-runs?per_page=100&page=%d", api, sha, page), &runs) != nil {
			return "unknown"
		}

		if page == 1 && len(runs.CheckRuns) == 0 && runs.TotalCount == 0 {
			return "none"
		}

		for _, r := range runs.CheckRuns {
			switch {
			case r.Status != "completed":
				result = "pending"
			case r.Conclusion != "success" && r.Conclusion != "neutral" && r.Conclusion != "skipped":
				return "failing"
			}
		}

		read += len(runs.CheckRuns)

		if read >= runs.TotalCount {
			return result
		}

		if len(runs.CheckRuns) == 0 {
			return "unknown"
		}
	}

	return "unknown"
}

// raw GETs a file's raw contents from the contents API.
func (g *GitHub) raw(url string) ([]byte, error) {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/vnd.github.raw+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Authorization", "Bearer "+g.Token)

	resp, err := g.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("GET %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", url, resp.StatusCode)
	}

	return io.ReadAll(resp.Body)
}

// WritePRs writes the PR triage: a row per PR, then each reason.
func WritePRs(w io.Writer, repo string, prs []PRTriage) error {
	if len(prs) == 0 {
		_, err := fmt.Fprintf(w, "%s: no open Dependabot PRs\n", repo)

		return err
	}

	width := textWidth()

	fmt.Fprintf(w, "%s: %s from Dependabot\n\n", repo, plural(len(prs), "open PR"))

	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PR\tPACKAGE\tCHANGE\tCI\tWHAT IT DOES")

	for _, p := range prs {
		change := p.From + " → " + p.To
		if p.From == "" {
			change = plural(len(p.MajorChanges), "major change")
			if len(p.MajorChanges) == 0 {
				change = "grouped"
			}
		}

		if p.Major != nil && *p.Major && len(p.MajorChanges) == 0 {
			change += " (major)"
		}

		fmt.Fprintf(tw, "#%d\t%s\t%s\t%s\t%s\n", p.Number, p.Package, change, p.CI, p.Class)
	}

	if err := tw.Flush(); err != nil {
		return err
	}

	for _, p := range prs {
		fmt.Fprintf(w, "\n#%d %s\n", p.Number, p.Title)
		fmt.Fprint(w, wrap(p.Reason, "  ", width))

		for _, m := range p.MajorChanges {
			fmt.Fprint(w, wrap("major: "+m, "  ", width))
		}

		for _, a := range p.Adds {
			fmt.Fprint(w, wrap(fmt.Sprintf("adds %s %s %s (%s, %s): %s", a.Package, a.Version, a.ID, a.Severity, a.Verdict, a.Summary), "  ", width))
		}
	}

	return nil
}
