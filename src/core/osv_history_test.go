package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// historyFake is an OSV that lists ids per package (querybatch) and serves the records at
// /v1/vulns/<id>, counting what it was asked.
type historyFake struct {
	ids     map[string][]string       // package name -> ids querybatch lists for it
	records map[string]map[string]any // id -> record body
	status  map[string]int            // id -> non-200 status to answer with
	delay   time.Duration             // how long each record fetch takes
	mu      sync.Mutex
	fetched map[string]int // id -> times fetched
	batches []historyBatch
	inFlt   atomic.Int64
	maxFlt  atomic.Int64
}

type historyBatch struct {
	Queries []struct {
		Package struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		} `json:"package"`
	} `json:"queries"`
}

func (f *historyFake) serve(t *testing.T) *OSV {
	t.Helper()

	f.fetched = map[string]int{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := strings.CutPrefix(r.URL.Path, "/v1/vulns/"); ok {
			n := f.inFlt.Add(1)
			defer f.inFlt.Add(-1)

			for {
				m := f.maxFlt.Load()
				if n <= m || f.maxFlt.CompareAndSwap(m, n) {
					break
				}
			}

			time.Sleep(f.delay)

			f.mu.Lock()
			f.fetched[id]++
			f.mu.Unlock()

			if code := f.status[id]; code != 0 {
				http.Error(w, "boom", code)

				return
			}

			_ = json.NewEncoder(w).Encode(f.records[id])

			return
		}

		var body historyBatch
		_ = json.NewDecoder(r.Body).Decode(&body)

		f.mu.Lock()
		f.batches = append(f.batches, body)
		f.mu.Unlock()

		results := make([]any, len(body.Queries))
		for i, q := range body.Queries {
			results[i] = batchResult("", f.ids[q.Package.Name]...)
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	}))

	t.Cleanup(srv.Close)

	return &OSV{BaseURL: srv.URL, Client: srv.Client()}
}

func rec(id, published, severity string, aliases ...string) map[string]any {
	return map[string]any{
		"id": id, "published": published, "summary": id + " summary", "aliases": aliases,
		"database_specific": map[string]string{"severity": severity},
	}
}

func historyOf(t *testing.T, o *OSV, names ...string) map[string][]PastAdvisory {
	t.Helper()

	h, err := o.History(EcosystemPyPI, names)
	if err != nil {
		t.Fatal(err)
	}

	return h
}

func TestOSVHistoryCountsOneVulnerabilityOnceWithEarliestDateAndHighestSeverity(t *testing.T) {
	f := &historyFake{
		ids: map[string][]string{
			// One vulnerability under three ids (PYSEC listed first, so it leads the group), plus a distinct one.
			"Pkg-A": {"PYSEC-1", "GHSA-1", "CVE-1", "GHSA-2"},
			// GHSA-2 is listed under a second package too.
			"pkg-b": {"GHSA-2"},
			"clean": {},
		},
		records: map[string]map[string]any{
			"PYSEC-1": rec("PYSEC-1", "2023-01-15T00:00:00Z", "", "CVE-1", "GHSA-1"),
			"GHSA-1":  rec("GHSA-1", "2023-03-01T00:00:00Z", "MODERATE", "CVE-1"),
			"CVE-1":   rec("CVE-1", "2023-02-10T00:00:00Z", "HIGH", "GHSA-1"),
			"GHSA-2":  rec("GHSA-2", "2024-06-01T12:30:00Z", "LOW"),
		},
	}

	o := f.serve(t)

	// npm is asked for, so a hard-coded ecosystem in the query would show.
	got, err := o.History(EcosystemNPM, []string{"Pkg-A", "pkg-b", "clean"})
	if err != nil {
		t.Fatal(err)
	}

	want := map[string][]PastAdvisory{
		"Pkg-A": {
			// The GitHub id wins; the earliest of the three records' dates; the highest severity.
			{ID: "GHSA-1", Published: time.Date(2023, 1, 15, 0, 0, 0, 0, time.UTC), Severity: "high"},
			{ID: "GHSA-2", Published: time.Date(2024, 6, 1, 12, 30, 0, 0, time.UTC), Severity: "low"},
		},
		"pkg-b": {{ID: "GHSA-2", Published: time.Date(2024, 6, 1, 12, 30, 0, 0, time.UTC), Severity: "low"}},
	}

	if !reflect.DeepEqual(got, want) {
		t.Errorf("history\n got %+v\nwant %+v", got, want)
	}

	// A package with no advisories is absent, not an empty entry; the key is the name as given.
	if _, ok := got["clean"]; ok {
		t.Errorf("package without advisories is in the result: %v", got["clean"])
	}

	// The ids came from one querybatch for every package, in the order asked, with the ecosystem.
	if len(f.batches) != 1 || len(f.batches[0].Queries) != 3 {
		t.Fatalf("batches = %+v, want one batch of 3 queries", f.batches)
	}

	for i, name := range []string{"Pkg-A", "pkg-b", "clean"} {
		q := f.batches[0].Queries[i].Package
		if q.Name != name || q.Ecosystem != EcosystemNPM {
			t.Errorf("query %d = %+v, want %s in %s", i, q, name, EcosystemNPM)
		}
	}

	// Each record is fetched exactly once, GHSA-2 included though two packages list it.
	for id := range f.records {
		if n := f.fetched[id]; n != 1 {
			t.Errorf("%s fetched %d times, want 1", id, n)
		}
	}

	if len(f.fetched) != len(f.records) {
		t.Errorf("fetched %v, want exactly the %d listed ids", f.fetched, len(f.records))
	}
}

// Every run lists advisories in the order querybatch gave the ids, however the concurrent
// fetches finish.
func TestOSVHistoryOrderIsDeterministic(t *testing.T) {
	f := &historyFake{ids: map[string][]string{}, records: map[string]map[string]any{}, delay: time.Millisecond}

	var wantIDs []string

	for i := 0; i < 30; i++ {
		id := fmt.Sprintf("GHSA-%02d", 29-i) // not alphabetical: list order is what must survive
		f.records[id] = rec(id, fmt.Sprintf("2022-01-%02dT00:00:00Z", i%27+1), "high")
		f.ids["many"] = append(f.ids["many"], id)
		wantIDs = append(wantIDs, id)
	}

	o := f.serve(t)

	for run := 0; run < 5; run++ {
		var gotIDs []string
		for _, a := range historyOf(t, o, "many")["many"] {
			gotIDs = append(gotIDs, a.ID)
		}

		if !reflect.DeepEqual(gotIDs, wantIDs) {
			t.Fatalf("run %d order %v, want %v", run, gotIDs, wantIDs)
		}
	}
}

func TestOSVHistoryFailedRecordFailsTheWholeCall(t *testing.T) {
	for name, status := range map[string]map[string]int{
		"server error": {"GHSA-bad": 500},
		"not found":    {"GHSA-bad": 404},
	} {
		f := &historyFake{
			ids:     map[string][]string{"p": {"GHSA-ok", "GHSA-bad"}, "q": {"GHSA-ok2"}},
			records: map[string]map[string]any{"GHSA-ok": rec("GHSA-ok", "2023-01-01T00:00:00Z", "high"), "GHSA-ok2": rec("GHSA-ok2", "2023-01-01T00:00:00Z", "low")},
			status:  status,
		}

		o := f.serve(t)

		got, err := o.History(EcosystemPyPI, []string{"p", "q"})
		if err == nil {
			t.Fatalf("%s: a failing record returned %v and no error", name, got)
		}

		if got != nil {
			t.Errorf("%s: partial map returned alongside the error: %v", name, got)
		}

		if !strings.Contains(err.Error(), "GHSA-bad") || !strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", status["GHSA-bad"])) {
			t.Errorf("%s: error should name the id and status, got %v", name, err)
		}
	}
}

func TestOSVHistoryUndecodableRecordFailsTheWholeCall(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/vulns/") {
			_, _ = w.Write([]byte("{not json"))

			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{batchResult("", "GHSA-1")}})
	}))
	defer srv.Close()

	got, err := (&OSV{BaseURL: srv.URL, Client: srv.Client()}).History(EcosystemPyPI, []string{"p"})
	if err == nil || got != nil || !strings.Contains(err.Error(), "GHSA-1") {
		t.Errorf("got %v, %v; want nil and an error naming GHSA-1", got, err)
	}
}

func TestOSVHistoryFetchesAtMostEightRecordsAtOnce(t *testing.T) {
	f := &historyFake{ids: map[string][]string{}, records: map[string]map[string]any{}, delay: 40 * time.Millisecond}

	for i := 0; i < 64; i++ {
		id := fmt.Sprintf("GHSA-%02d", i)
		f.records[id] = rec(id, "2023-01-01T00:00:00Z", "low")
		f.ids["big"] = append(f.ids["big"], id)
	}

	o := f.serve(t)

	if got := len(historyOf(t, o, "big")["big"]); got != 64 {
		t.Fatalf("got %d advisories, want 64", got)
	}

	// Bounded above by the semaphore, and the fetches really are concurrent (not serial).
	if max := f.maxFlt.Load(); max > 8 {
		t.Errorf("%d record fetches in flight at once, want at most 8", max)
	} else if max < 2 {
		t.Errorf("only %d record fetch in flight: fetches are not concurrent", max)
	}
}

func TestOSVHistoryEmptyPackageListMakesNoRequest(t *testing.T) {
	f := &historyFake{}
	o := f.serve(t)

	for _, names := range [][]string{nil, {}} {
		got, err := o.History(EcosystemPyPI, names)
		if err != nil || len(got) != 0 {
			t.Errorf("History(%v) = %v, %v; want empty and no error", names, got, err)
		}
	}

	if len(f.batches) != 0 || len(f.fetched) != 0 {
		t.Errorf("empty list still made requests: %d batches, %v fetched", len(f.batches), f.fetched)
	}
}
