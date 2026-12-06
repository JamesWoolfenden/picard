package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// pagedServer answers a list endpoint 100 items at a time with a Link header, like GitHub,
// and counts requests per path. failPage > 0 makes that page a 500.
type pagedServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests map[string]int
}

func (p *pagedServer) count(path string) int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.requests[path]
}

func newPagedServer(t *testing.T, lists map[string][]any, failPage int, other http.HandlerFunc) *pagedServer {
	t.Helper()

	p := &pagedServer{requests: map[string]int{}}

	p.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		items, ok := lists[r.URL.Path]
		if !ok {
			if other != nil {
				other(w, r)

				return
			}

			http.NotFound(w, r)

			return
		}

		p.mu.Lock()
		p.requests[r.URL.Path]++
		p.mu.Unlock()

		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}

		if page == failPage {
			http.Error(w, "boom", http.StatusInternalServerError)

			return
		}

		lo, hi := (page-1)*100, page*100
		if lo > len(items) {
			lo = len(items)
		}

		if hi > len(items) {
			hi = len(items)
		}

		if hi < len(items) {
			w.Header().Set("Link", fmt.Sprintf(`<%s%s?per_page=100&page=%d>; rel="next"`, p.URL, r.URL.Path, page+1))
		}

		_ = json.NewEncoder(w).Encode(items[lo:hi])
	}))

	t.Cleanup(p.Close)

	return p
}

// settingsBasics serves the settings endpoints that aren't lists, so only paging can fail.
func settingsBasics(w http.ResponseWriter, r *http.Request) bool {
	switch r.URL.Path {
	case "/repos/o/r/vulnerability-alerts":
		w.WriteHeader(http.StatusNoContent)
	case "/repos/o/r/automated-security-fixes":
		_ = json.NewEncoder(w).Encode(map[string]bool{"enabled": true, "paused": false})
	default:
		return false
	}

	return true
}

// busyRepo is n Dependabot PRs and n alerts, alert i being for the package PR i bumps.
func busyRepo(n int) map[string][]any {
	var pulls, alerts []any

	for i := 1; i <= n; i++ {
		pulls = append(pulls, map[string]any{
			"number": i, "title": fmt.Sprintf("Bump pkg%d", i),
			"user": map[string]string{"login": "dependabot[bot]"},
			"head": map[string]string{"ref": fmt.Sprintf("dependabot/pip/pkg%d-1.0.0", i)},
		})
		alerts = append(alerts, map[string]any{
			"number": i, "dependency": map[string]any{"package": map[string]string{"name": fmt.Sprintf("pkg%d", i)}},
		})
	}

	return map[string][]any{"/repos/o/r/pulls": pulls, "/repos/o/r/dependabot/alerts": alerts}
}

func TestSettingsReadEveryPageOfOpenPRsAndAlerts(t *testing.T) {
	srv := newPagedServer(t, busyRepo(250), 0, func(w http.ResponseWriter, r *http.Request) {
		if !settingsBasics(w, r) {
			http.NotFound(w, r)
		}
	})
	gh := &GitHub{BaseURL: srv.URL, Client: srv.Client()}

	s, err := CheckDependabotSettings(gh, "o/r", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	if len(s.PRs) != 250 {
		t.Fatalf("PRs = %d, want all 250 across three pages", len(s.PRs))
	}

	// PR 250 and its alert are both on page 3.
	if last := s.PRs[249]; last.Number != 250 || !last.Security {
		t.Errorf("last PR = #%d security=%v, want #250 marked as a security fix", last.Number, last.Security)
	}
}

func TestSettingsFailedLaterPageFailsTheWholeRead(t *testing.T) {
	for _, path := range []string{"/repos/o/r/pulls", "/repos/o/r/dependabot/alerts"} {
		lists := busyRepo(250)

		srv := newPagedServer(t, map[string][]any{path: lists[path]}, 2, func(w http.ResponseWriter, r *http.Request) {
			// the other list is served whole, so only `path` can fail
			if settingsBasics(w, r) {
				return
			}

			other := busyRepo(250)[r.URL.Path]
			if other == nil {
				http.NotFound(w, r)

				return
			}

			_ = json.NewEncoder(w).Encode(other[:5])
		})
		gh := &GitHub{BaseURL: srv.URL, Client: srv.Client()}

		s, err := CheckDependabotSettings(gh, "o/r", t.TempDir())
		if err == nil {
			t.Errorf("%s: a failing second page gave no error, with %d PRs read", path, len(s.PRs))
		} else if !strings.Contains(err.Error(), "500") {
			t.Errorf("%s: error %v is not the failing page's", path, err)
		}
	}
}

func TestSettingsSmallListsAreOneRequestEach(t *testing.T) {
	srv := newPagedServer(t, busyRepo(100), 0, func(w http.ResponseWriter, r *http.Request) {
		if !settingsBasics(w, r) {
			http.NotFound(w, r)
		}
	})
	gh := &GitHub{BaseURL: srv.URL, Client: srv.Client()}

	s, err := CheckDependabotSettings(gh, "o/r", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	if len(s.PRs) != 100 {
		t.Errorf("PRs = %d, want 100", len(s.PRs))
	}

	for _, path := range []string{"/repos/o/r/pulls", "/repos/o/r/dependabot/alerts"} {
		if n := srv.count(path); n != 1 {
			t.Errorf("%s: %d requests for a list of exactly 100, want 1", path, n)
		}
	}
}

// prFilesRepo serves one PR whose changed files are n entries, the lock file being the last.
func prFilesServer(t *testing.T, n, failPage int) (*pagedServer, string) {
	t.Helper()

	base, err := os.ReadFile("testdata/ui-package-lock.json")
	if err != nil {
		t.Fatal(err)
	}

	var files []any

	for i := 1; i < n; i++ {
		files = append(files, map[string]string{"filename": fmt.Sprintf("docs/f%d.md", i)})
	}

	files = append(files, map[string]string{"filename": "ui/package-lock.json"})

	srv := newPagedServer(t, map[string][]any{"/repos/o/r/pulls/1/files": files}, failPage, func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/repos/o/r/contents/ui/package-lock.json" {
			_, _ = w.Write(base)

			return
		}

		http.NotFound(w, r)
	})

	return srv, string(base)
}

func triageOne(t *testing.T, srv *pagedServer, lock string) ([]PRTriage, error) {
	t.Helper()

	osv := uuidOSV()
	t.Cleanup(osv.Close)

	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"ui/package-lock.json": lock})

	pr := PullRequest{Number: 1, Title: "Bump vitest from 1.0.0 to 2.0.0 in /ui"}
	pr.Head.SHA, pr.Base.SHA = "head1", "base"

	return TriagePRs(&GitHub{BaseURL: srv.URL, Client: srv.Client()}, "o/r", dir, []PullRequest{pr},
		Options{OSV: &OSV{BaseURL: osv.URL, Client: osv.Client()}})
}

func TestTriageFindsLockOnSecondPageOfPRFiles(t *testing.T) {
	srv, lock := prFilesServer(t, 150, 0)

	got, err := triageOne(t, srv, lock)
	if err != nil {
		t.Fatal(err)
	}

	if len(got[0].Files) != 150 {
		t.Errorf("Files = %d, want all 150 across two pages", len(got[0].Files))
	}

	if len(got[0].Locks) != 1 || got[0].Locks[0] != "ui/package-lock.json" {
		t.Errorf("Locks = %v (class %s), want the lock file listed on page 2", got[0].Locks, got[0].Class)
	}
}

func TestTriageFailedLaterFilesPageFailsTheTriage(t *testing.T) {
	srv, lock := prFilesServer(t, 150, 2)

	if got, err := triageOne(t, srv, lock); err == nil {
		t.Errorf("a failing second page of files gave no error; PR classed %q with %d files", got[0].Class, len(got[0].Files))
	}
}

func TestTriageSmallFileListIsOneRequest(t *testing.T) {
	srv, lock := prFilesServer(t, 100, 0)

	got, err := triageOne(t, srv, lock)
	if err != nil {
		t.Fatal(err)
	}

	if len(got[0].Files) != 100 {
		t.Errorf("Files = %d, want 100", len(got[0].Files))
	}

	if n := srv.count("/repos/o/r/pulls/1/files"); n != 1 {
		t.Errorf("%d requests for a file list of exactly 100, want 1", n)
	}
}
