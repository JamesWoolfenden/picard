package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
)

type fakeRun struct {
	Status     string `json:"status"`
	Conclusion string `json:"conclusion"`
}

func passingRuns(n int) []fakeRun {
	runs := make([]fakeRun, n)
	for i := range runs {
		runs[i] = fakeRun{"completed", "success"}
	}

	return runs
}

// checksServer serves check runs as GitHub does: per_page runs of the pages slice per request,
// reporting total as total_count whatever the pages hold. A page past the end is empty.
func checksServer(t *testing.T, total int, pages [][]fakeRun, hits *int32) *GitHub {
	t.Helper()

	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(hits, 1)

		page, _ := strconv.Atoi(r.URL.Query().Get("page"))
		if page < 1 {
			page = 1
		}

		runs := []fakeRun{}
		if page <= len(pages) {
			runs = pages[page-1]
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": total, "check_runs": runs})
	}))
	t.Cleanup(gh.Close)

	return &GitHub{BaseURL: gh.URL, Client: gh.Client()}
}

func TestChecksReadsEveryPageOfCheckRuns(t *testing.T) {
	failing := append(passingRuns(100), fakeRun{"completed", "failure"})
	pending := append(passingRuns(100), fakeRun{"in_progress", ""})
	clean := append(passingRuns(100), fakeRun{"completed", "success"})

	cases := []struct {
		name  string
		total int
		pages [][]fakeRun
		want  string
	}{
		{"failure on page 2", 101, [][]fakeRun{failing[:100], failing[100:]}, "failing"},
		{"pending on page 2", 101, [][]fakeRun{pending[:100], pending[100:]}, "pending"},
		{"all passing over two pages", 101, [][]fakeRun{clean[:100], clean[100:]}, "passing"},
		{"total larger than the server returns", 150, [][]fakeRun{passingRuns(100)}, "unknown"},
		{"total never reached within the page cap", 1000000, nil, "unknown"},
		{"single page", 2, [][]fakeRun{passingRuns(2)}, "passing"},
		{"none", 0, nil, "none"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var hits int32

			pages := c.pages
			if c.name == "total never reached within the page cap" {
				// A lying total_count with endless full pages must stop at the cap.
				for i := 0; i < maxCheckPages+5; i++ {
					pages = append(pages, passingRuns(100))
				}
			}

			g := checksServer(t, c.total, pages, &hits)

			if got := g.checks(g.BaseURL+"/repos/o/r", "sha"); got != c.want {
				t.Errorf("checks = %q, want %q", got, c.want)
			}

			if int(hits) > maxCheckPages {
				t.Errorf("made %d requests, cap is %d", hits, maxCheckPages)
			}
		})
	}
}

// conclusionServer serves one page of check runs whose conclusions are sent as given; a nil
// conclusion is sent as JSON null, as GitHub does for a run that has not concluded.
func conclusionServer(t *testing.T, runs []map[string]any) *GitHub {
	t.Helper()

	gh := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"total_count": len(runs), "check_runs": runs})
	}))
	t.Cleanup(gh.Close)

	return &GitHub{BaseURL: gh.URL, Client: gh.Client()}
}

func run(status string, conclusion any) map[string]any {
	return map[string]any{"status": status, "conclusion": conclusion}
}

func TestChecksTreatsEveryNonSuccessConclusionAsFailing(t *testing.T) {
	cases := []struct {
		name string
		runs []map[string]any
		want string
	}{
		{"success", []map[string]any{run("completed", "success")}, "passing"},
		{"neutral", []map[string]any{run("completed", "neutral")}, "passing"},
		{"skipped", []map[string]any{run("completed", "skipped")}, "passing"},
		{"failure", []map[string]any{run("completed", "failure")}, "failing"},
		{"timed_out", []map[string]any{run("completed", "timed_out")}, "failing"},
		{"cancelled", []map[string]any{run("completed", "cancelled")}, "failing"},
		{"action_required", []map[string]any{run("completed", "action_required")}, "failing"},
		{"startup_failure", []map[string]any{run("completed", "startup_failure")}, "failing"},
		{"stale", []map[string]any{run("completed", "stale")}, "failing"},
		{"unknown future conclusion", []map[string]any{run("completed", "something_new")}, "failing"},
		{"null conclusion on a completed run", []map[string]any{run("completed", nil)}, "failing"},
		{"in_progress", []map[string]any{run("in_progress", nil)}, "pending"},
		{"queued", []map[string]any{run("queued", nil)}, "pending"},
		{"one action_required among successes", []map[string]any{
			run("completed", "success"), run("completed", "action_required"), run("completed", "success"),
		}, "failing"},
		{"pending and action_required", []map[string]any{
			run("in_progress", nil), run("completed", "action_required"),
		}, "failing"},
		{"action_required then pending", []map[string]any{
			run("completed", "action_required"), run("queued", nil),
		}, "failing"},
		{"pending among successes", []map[string]any{
			run("completed", "success"), run("queued", nil),
		}, "pending"},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			g := conclusionServer(t, c.runs)

			if got := g.checks(g.BaseURL+"/repos/o/r", "sha"); got != c.want {
				t.Errorf("checks = %q, want %q", got, c.want)
			}
		})
	}
}
