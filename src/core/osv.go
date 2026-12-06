package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultOSVURL is the public OSV API - the same advisory data GitHub's Dependabot alerts
// come from (GHSA), plus PyPI's own.
const DefaultOSVURL = "https://api.osv.dev"

// Advisory is one vulnerability affecting a locked package version.
type Advisory struct {
	ID       string   `json:"id"`
	Aliases  []string `json:"aliases,omitempty"`
	Summary  string   `json:"summary"`
	Details  string   `json:"-"`
	Severity string   `json:"severity"`
	// Fixed is the lowest version that fixes this advisory above the locked one, or "".
	Fixed string `json:"fixed,omitempty"`
	// Versions are the locked versions of the package the advisory was found against (npm,
	// where a package can be installed at several); empty otherwise.
	Versions []string `json:"-"`
	// FixRefs are the advisory's FIX references - usually the commit or pull request.
	FixRefs []string `json:"fix_refs,omitempty"`
	// AffectedPackages are the import paths the advisory names as vulnerable (Go advisories
	// do); Compiled, those the build compiles in, when CompiledKnown.
	AffectedPackages []string `json:"affected_packages,omitempty"`
	Compiled         []string `json:"compiled,omitempty"`
	CompiledKnown    bool     `json:"compiled_known,omitempty"`
	// GoReach is what govulncheck's call graph says about it, when govulncheck ran.
	GoReach *GoReach `json:"go_reach,omitempty"`
	// Assessment, Verdict and Reason are this advisory's own triage (see Triage); the
	// Finding carries the package-level summary.
	Assessment *Assessment `json:"assessment,omitempty"`
	Verdict    Verdict     `json:"verdict,omitempty"`
	Reason     string      `json:"reason,omitempty"`
	// KEV: in CISA's Known Exploited Vulnerabilities catalog (added KEVAdded); EPSS: FIRST's
	// 30-day exploitation probability, 0 when unknown. See exploit.go.
	KEV      bool    `json:"kev,omitempty"`
	KEVAdded string  `json:"kev_added,omitempty"`
	EPSS     float64 `json:"epss,omitempty"`
}

// OSV is a minimal client for the batch query and per-vulnerability endpoints.
type OSV struct {
	BaseURL string
	Client  *http.Client
}

// NewOSV returns a client for the public OSV API.
func NewOSV() *OSV {
	return &OSV{BaseURL: DefaultOSVURL, Client: &http.Client{Timeout: 30 * time.Second}}
}

type osvQuery struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Version   string `json:"version"`
	PageToken string `json:"page_token,omitempty"`
}

type osvVuln struct {
	ID        string    `json:"id"`
	Published time.Time `json:"published"`
	Summary   string    `json:"summary"`
	Details   string    `json:"details"`
	Aliases   []string  `json:"aliases"`
	Affected  []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		Ranges []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
		EcosystemSpecific struct {
			Imports []struct {
				Path string `json:"path"`
			} `json:"imports"`
		} `json:"ecosystem_specific"`
	} `json:"affected"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	References []struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"references"`
}

// queryVersions are the versions of a package to look up. A Python lock's variants are
// builds of one release for different platforms, so its primary version stands for them
// all; an npm package locked at several versions (nested node_modules) really installs each
// one, so each is looked up.
func queryVersions(ecosystem string, p *Package) []string {
	if ecosystem != EcosystemNPM || len(p.Variants) == 0 {
		return []string{p.Version}
	}

	versions := make([]string, 0, len(p.Variants))
	for _, v := range p.Variants {
		versions = append(versions, v.Version)
	}

	return versions
}

// Query returns the advisories for each package (by name as the lock spells it) at its
// locked version(s), looked up in the given OSV ecosystem (EcosystemPyPI or EcosystemNPM).
func (o *OSV) Query(ecosystem string, packages []*Package) (map[string][]Advisory, error) {
	var (
		queries []osvQuery
		owners  []*Package // the package each query is about
		asked   []string   // the version each query asked for
	)

	for _, p := range packages {
		for _, version := range queryVersions(ecosystem, p) {
			var q osvQuery

			q.Package.Name = p.Name
			q.Package.Ecosystem = ecosystem
			q.Version = version

			queries = append(queries, q)
			owners = append(owners, p)
			asked = append(asked, version)
		}
	}

	pages, err := osvQueryAll(o, "querying OSV for "+ecosystem, queries,
		func(q osvQuery, token string) osvQuery { q.PageToken = token; return q },
		func(i int) string { return queries[i].Package.Name + "@" + queries[i].Version })
	if err != nil {
		return nil, err
	}

	result := map[string][]Advisory{}
	seen := map[string]bool{} // "<package>@<version>/<advisory>": one alert per package version
	fetched := map[string]*osvVuln{}

	for i, ids := range pages {
		name := owners[i].Name

		for _, id := range ids {
			key := name + "@" + asked[i] + "/" + id
			if seen[key] {
				continue
			}

			seen[key] = true

			vuln := fetched[id]
			if vuln == nil {
				var err error
				if vuln, err = o.vuln(id); err != nil {
					return nil, err
				}

				fetched[id] = vuln
			}

			adv := toAdvisory(vuln, ecosystem, name, asked[i])
			adv.Versions = []string{asked[i]}
			result[name] = append(result[name], adv)
		}
	}

	// Records of one vulnerability from several databases are folded together - within a
	// version, since a package locked at several versions is fixed (and shipped) per version.
	for name, advs := range result {
		var (
			order []string
			by    = map[string][]Advisory{}
		)

		for _, a := range advs {
			v := strings.Join(a.Versions, ",")
			if _, ok := by[v]; !ok {
				order = append(order, v)
			}

			by[v] = append(by[v], a)
		}

		var merged []Advisory
		for _, v := range order {
			merged = append(merged, mergeAliases(by[v])...)
		}

		result[name] = merged
	}

	return result, nil
}

// mergeAliases folds advisories that are the same vulnerability - OSV returns GitHub's
// record and the ecosystem's own (PYSEC-, GO-) side by side, aliasing each other - into
// one, so a vulnerability counts once, as Dependabot counts it. The GitHub id is kept as
// the id, the others become aliases; the highest severity and every fix reference are kept.
func mergeAliases(advs []Advisory) []Advisory {
	group := make([]int, len(advs)) // index of each advisory's group leader
	byName := map[string]int{}

	var find func(int) int
	find = func(i int) int {
		for group[i] != i {
			i = group[i]
		}

		return i
	}

	for i, a := range advs {
		group[i] = i

		for _, name := range append([]string{a.ID}, a.Aliases...) {
			if j, ok := byName[name]; ok {
				group[find(i)] = find(j)
			} else {
				byName[name] = i
			}
		}
	}

	merged := map[int]*Advisory{}

	var order []int

	for i := range advs {
		leader := find(i)

		m, ok := merged[leader]
		if !ok {
			c := advs[i]
			merged[leader], order = &c, append(order, leader)

			continue
		}

		m.absorb(advs[i])
	}

	out := make([]Advisory, 0, len(order))
	for _, leader := range order {
		out = append(out, *merged[leader])
	}

	return out
}

// absorb merges another record of the same vulnerability into a.
func (a *Advisory) absorb(b Advisory) {
	if !strings.HasPrefix(a.ID, "GHSA-") && strings.HasPrefix(b.ID, "GHSA-") {
		a.ID, b.ID = b.ID, a.ID
		a.Summary, a.Details = firstNonEmpty(b.Summary, a.Summary), firstNonEmpty(b.Details, a.Details)
	}

	names := map[string]bool{a.ID: true}

	var aliases []string

	for _, n := range append(append(append([]string(nil), a.Aliases...), b.ID), b.Aliases...) {
		if !names[n] {
			names[n] = true
			aliases = append(aliases, n)
		}
	}

	a.Aliases = aliases

	if severityRank[b.Severity] > severityRank[a.Severity] {
		a.Severity = b.Severity
	}

	if b.Fixed != "" && (a.Fixed == "" || CompareVersions(b.Fixed, a.Fixed) < 0) {
		a.Fixed = b.Fixed
	}

	a.Versions = mergeNames(a.Versions, b.Versions)
	a.FixRefs = mergeNames(a.FixRefs, b.FixRefs)
	a.AffectedPackages = mergeNames(a.AffectedPackages, b.AffectedPackages)
}

// History is every advisory ever published against each package, at any version - a
// package's track record, as opposed to its current exposure. Each is fetched for its date
// and severity, and records of one vulnerability from several databases count once.
func (o *OSV) History(ecosystem string, names []string) (map[string][]PastAdvisory, error) {
	ids, err := o.historyIDs(ecosystem, names)
	if err != nil {
		return nil, err
	}

	var (
		mu      sync.Mutex
		wg      sync.WaitGroup
		vulns   = map[string]*osvVuln{}
		failure error
		sem     = make(chan struct{}, 8)
	)

	for _, list := range ids {
		for _, id := range list {
			mu.Lock()
			_, seen := vulns[id]
			vulns[id] = nil
			mu.Unlock()

			if seen {
				continue
			}

			wg.Add(1)

			go func() {
				defer wg.Done()

				sem <- struct{}{}
				defer func() { <-sem }()

				v, err := o.vuln(id)

				mu.Lock()
				defer mu.Unlock()

				if err != nil && failure == nil {
					failure = err
				}

				vulns[id] = v
			}()
		}
	}

	wg.Wait()

	if failure != nil {
		return nil, failure
	}

	history := map[string][]PastAdvisory{}

	for name, list := range ids {
		advs := make([]Advisory, 0, len(list))
		published := map[string]time.Time{}

		for _, id := range list {
			v := vulns[id]
			advs = append(advs, toAdvisory(v, "PyPI", name, ""))
			published[id] = v.Published
		}

		for _, a := range mergeAliases(advs) {
			// The earliest of the records is when the vulnerability became public.
			when := published[a.ID]
			for _, alias := range a.Aliases {
				if t, ok := published[alias]; ok && (when.IsZero() || t.Before(when)) {
					when = t
				}
			}

			history[name] = append(history[name], PastAdvisory{ID: a.ID, Published: when, Severity: a.Severity})
		}
	}

	return history, nil
}

// maxOSVHistoryPages caps the rounds of paging historyIDs makes (each round fetches one page
// for every package still paging). A querybatch page holds up to 1000 ids, so 100 pages is
// 100,000 advisories against one package: far beyond any real package. A variable so tests can
// lower it.
var maxOSVHistoryPages = 100

// historyIDs lists the ids OSV has against each package, at any version.
func (o *OSV) historyIDs(ecosystem string, names []string) (map[string][]string, error) {
	type pkgQuery struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
		PageToken string `json:"page_token,omitempty"`
	}

	queries := make([]pkgQuery, len(names))

	for i, n := range names {
		queries[i].Package.Name = n
		queries[i].Package.Ecosystem = ecosystem
	}

	pages, err := osvQueryAll(o, "listing OSV history for "+ecosystem, queries,
		func(q pkgQuery, token string) pkgQuery { q.PageToken = token; return q },
		func(i int) string { return names[i] })
	if err != nil {
		return nil, err
	}

	ids := map[string][]string{}

	for i, list := range pages {
		if len(list) > 0 {
			ids[names[i]] = append(ids[names[i]], list...)
		}
	}

	return ids, nil
}

// osvQueryAll runs queries through querybatch and returns, per query (same order), every
// vulnerability id OSV lists for it. OSV pages a result with its own next_page_token (over
// 1,000 vulns for one query, or 3,000 across the batch); a follow-up batch holds only the
// queries that returned a token, with page_token set, and its results come back in that
// order, so each is mapped back to its original index. It fails the whole call, never
// returning a partial result, if a response does not hold one result per query asked, a
// query's token repeats, the rounds run past maxOSVHistoryPages, or a request fails.
// name labels query i in errors.
func osvQueryAll[Q any](o *OSV, what string, queries []Q, withToken func(Q, string) Q, name func(int) string) ([][]string, error) {
	type seenToken struct {
		idx   int
		token string
	}

	var (
		out     = make([][]string, len(queries))
		pending = queries
		index   = make([]int, len(queries)) // original index of each pending query
		seen    = map[seenToken]bool{}
	)

	for i := range index {
		index[i] = i
	}

	for round := 0; len(pending) > 0; round++ {
		if round >= maxOSVHistoryPages {
			return nil, fmt.Errorf("%s: %s still has more pages after %d; refusing to follow further",
				what, name(index[0]), maxOSVHistoryPages)
		}

		var batch struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
				NextPageToken string `json:"next_page_token"`
			} `json:"results"`
		}

		if err := o.post("/v1/querybatch", map[string]any{"queries": pending}, &batch); err != nil {
			return nil, err
		}

		if len(batch.Results) != len(pending) {
			return nil, fmt.Errorf("%s: OSV returned %d results for %d queries (first asked: %s)",
				what, len(batch.Results), len(pending), name(index[0]))
		}

		var (
			next      []Q
			nextIndex []int
		)

		for i, r := range batch.Results {
			orig := index[i]

			for _, v := range r.Vulns {
				out[orig] = append(out[orig], v.ID)
			}

			if r.NextPageToken == "" {
				continue
			}

			key := seenToken{orig, r.NextPageToken}
			if seen[key] {
				return nil, fmt.Errorf("%s: %s returned page token %q twice", what, name(orig), r.NextPageToken)
			}

			seen[key] = true

			next = append(next, withToken(queries[orig], r.NextPageToken))
			nextIndex = append(nextIndex, orig)
		}

		pending, index = next, nextIndex
	}

	return out, nil
}

func (o *OSV) vuln(id string) (*osvVuln, error) {
	resp, err := o.Client.Get(o.BaseURL + "/v1/vulns/" + id)
	if err != nil {
		return nil, fmt.Errorf("fetching %s: %w", id, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetching %s: HTTP %d", id, resp.StatusCode)
	}

	var v osvVuln
	if err := json.NewDecoder(resp.Body).Decode(&v); err != nil {
		return nil, fmt.Errorf("decoding %s: %w", id, err)
	}

	return &v, nil
}

func (o *OSV) post(path string, body any, into any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}

	resp, err := o.Client.Post(o.BaseURL+path, "application/json", bytes.NewReader(data))
	if err != nil {
		return fmt.Errorf("querying OSV: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("querying OSV: HTTP %d", resp.StatusCode)
	}

	return json.NewDecoder(resp.Body).Decode(into)
}

// sameName compares an advisory's package name with a lock's: PyPI names are normalized
// (PEP 503); npm names and Go module paths are case-sensitive and compared as they are.
func sameName(ecosystem, a, b string) bool {
	if ecosystem == EcosystemNPM || ecosystem == EcosystemGo {
		return a == b
	}

	return NormalizeName(a) == NormalizeName(b)
}

// toAdvisory converts an OSV record for the given package at the version that was looked up.
func toAdvisory(v *osvVuln, ecosystem, name, version string) Advisory {
	a := Advisory{
		ID:       v.ID,
		Aliases:  v.Aliases,
		Summary:  strings.TrimSpace(v.Summary),
		Details:  v.Details,
		Severity: strings.ToLower(v.DatabaseSpecific.Severity),
	}
	if a.Severity == "" {
		a.Severity = "unknown"
	}

	if a.Summary == "" {
		a.Summary = firstLine(v.Details)
	}

	for _, ref := range v.References {
		if ref.Type == "FIX" {
			a.FixRefs = append(a.FixRefs, ref.URL)
		}
	}

	for _, aff := range v.Affected {
		if !sameName(ecosystem, aff.Package.Name, name) {
			continue
		}

		for _, imp := range aff.EcosystemSpecific.Imports {
			a.AffectedPackages = mergeNames(a.AffectedPackages, []string{imp.Path})
		}

		for _, r := range aff.Ranges {
			for _, ev := range r.Events {
				fixed, ok := ev["fixed"]
				if !ok || CompareVersions(fixed, version) <= 0 {
					continue
				}

				if a.Fixed == "" || CompareVersions(fixed, a.Fixed) < 0 {
					a.Fixed = fixed
				}
			}
		}
	}

	return a
}

var githubFixRe = regexp.MustCompile(`^https://github\.com/[^/]+/[^/]+/(commit/[0-9a-f]{7,40}|pull/\d+)/?$`)

// FetchFixPatch returns the code change behind the first GitHub commit or pull request
// among an advisory's FIX references (GitHub serves either as a patch at <url>.patch), or
// "" if there isn't one or it can't be fetched - the assessment then works from the
// advisory text alone.
func FetchFixPatch(client *http.Client, refs []string) string {
	patch, _ := fetchFixPatch(client, refs)

	return patch
}

// fetchFixPatch is FetchFixPatch that also says whether the patch is missing because a
// fetch failed: true only when there was a GitHub fix reference to try, none could be
// fetched, and so the empty patch is not "the advisory has none".
func fetchFixPatch(client *http.Client, refs []string) (patch string, failed bool) {
	for _, ref := range refs {
		ref = strings.TrimSuffix(ref, "/")
		if !githubFixRe.MatchString(ref) {
			continue
		}

		resp, err := client.Get(ref + ".patch")
		if err != nil {
			failed = true

			continue
		}

		data, err := io.ReadAll(io.LimitReader(resp.Body, 256*1024))
		resp.Body.Close()

		if err == nil && resp.StatusCode == http.StatusOK {
			return string(data), false
		}

		failed = true
	}

	return "", failed
}

func firstLine(s string) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}

	return s
}

var versionPartRe = regexp.MustCompile(`\d+`)

// CompareVersions orders two versions by their numeric release components - enough for
// "which fix is higher" between PyPI releases, without a full PEP 440 implementation
// (pre-releases and local tags like "+cpu" compare by their numbers only).
func CompareVersions(a, b string) int {
	pa := versionPartRe.FindAllString(strings.SplitN(a, "+", 2)[0], -1)
	pb := versionPartRe.FindAllString(strings.SplitN(b, "+", 2)[0], -1)

	for i := 0; i < len(pa) || i < len(pb); i++ {
		var x, y int
		if i < len(pa) {
			x, _ = strconv.Atoi(pa[i])
		}

		if i < len(pb) {
			y, _ = strconv.Atoi(pb[i])
		}

		if x != y {
			if x < y {
				return -1
			}

			return 1
		}
	}

	return 0
}
