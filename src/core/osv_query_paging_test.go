package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

type fakeBatchQuery struct {
	Package struct {
		Name string `json:"name"`
	} `json:"package"`
	PageToken string `json:"page_token"`
}

// batchServer answers querybatch with answer(call, queries) and any /v1/vulns/<id> with a
// bare record; it keeps every querybatch request body it saw.
func batchServer(answer func(call int, qs []fakeBatchQuery, w http.ResponseWriter)) (*httptest.Server, *[][]fakeBatchQuery) {
	var (
		mu   sync.Mutex
		seen [][]fakeBatchQuery
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := strings.CutPrefix(r.URL.Path, "/v1/vulns/"); ok {
			_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "summary": id})

			return
		}

		var body struct {
			Queries []fakeBatchQuery `json:"queries"`
		}

		_ = json.NewDecoder(r.Body).Decode(&body)

		mu.Lock()
		seen = append(seen, body.Queries)
		call := len(seen)
		mu.Unlock()

		answer(call, body.Queries, w)
	}))

	return srv, &seen
}

func batchResult(token string, ids ...string) map[string]any {
	vulns := []map[string]string{}
	for _, id := range ids {
		vulns = append(vulns, map[string]string{"id": id})
	}

	res := map[string]any{"vulns": vulns}
	if token != "" {
		res["next_page_token"] = token
	}

	return res
}

func advIDs(advs []Advisory) string {
	var ids []string
	for _, a := range advs {
		ids = append(ids, a.ID)
	}

	return strings.Join(ids, ",")
}

func TestOSVQueryFollowsPageTokensAndKeepsEachPageWithItsPackage(t *testing.T) {
	srv, seen := batchServer(func(call int, qs []fakeBatchQuery, w http.ResponseWriter) {
		var results []any

		switch call {
		case 1:
			results = []any{batchResult("ta", "GHSA-A"), batchResult("", "GHSA-B"), batchResult("tc", "GHSA-C")}
		case 2:
			results = []any{batchResult("", "GHSA-A2"), batchResult("", "GHSA-C2")}
		default:
			http.Error(w, "unexpected call", http.StatusTeapot)

			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	defer srv.Close()

	o := &OSV{BaseURL: srv.URL, Client: srv.Client()}

	got, err := o.Query(EcosystemNPM, []*Package{
		{Name: "pa", Version: "1"}, {Name: "pb", Version: "1"}, {Name: "pc", Version: "1"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if g := advIDs(got["pa"]); g != "GHSA-A,GHSA-A2" {
		t.Errorf("pa advisories = %q, want both pages", g)
	}

	if g := advIDs(got["pb"]); g != "GHSA-B" {
		t.Errorf("pb advisories = %q", g)
	}

	if g := advIDs(got["pc"]); g != "GHSA-C,GHSA-C2" {
		t.Errorf("pc advisories = %q, want both pages", g)
	}

	if len(*seen) != 2 {
		t.Fatalf("made %d querybatch calls, want 2", len(*seen))
	}

	follow := (*seen)[1]
	if len(follow) != 2 || follow[0].Package.Name != "pa" || follow[0].PageToken != "ta" ||
		follow[1].Package.Name != "pc" || follow[1].PageToken != "tc" {
		t.Errorf("follow-up should hold only pa(ta) and pc(tc), got %+v", follow)
	}
}

func TestOSVQueryDedupesAnIdRepeatedAcrossPages(t *testing.T) {
	srv, _ := batchServer(func(call int, qs []fakeBatchQuery, w http.ResponseWriter) {
		res := batchResult("t1", "GHSA-A")
		if call > 1 {
			res = batchResult("", "GHSA-A", "GHSA-A")
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{res}})
	})
	defer srv.Close()

	got, err := (&OSV{BaseURL: srv.URL, Client: srv.Client()}).Query(EcosystemNPM, []*Package{{Name: "pa", Version: "1"}})
	if err != nil {
		t.Fatal(err)
	}

	if g := advIDs(got["pa"]); g != "GHSA-A" {
		t.Errorf("advisories = %q, want GHSA-A once", g)
	}
}

func TestOSVQueryStopsOnEndlessFreshTokens(t *testing.T) {
	lowerCaps(t, 5, 5)

	var n atomic.Int64

	srv, _ := batchServer(func(call int, qs []fakeBatchQuery, w http.ResponseWriter) {
		n.Add(1)

		token := fmt.Sprintf("tok-%d", call)
		if call >= hardStop {
			token = ""
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{batchResult(token, fmt.Sprintf("GHSA-%d", call))}})
	})
	defer srv.Close()

	got, err := (&OSV{BaseURL: srv.URL, Client: srv.Client()}).Query(EcosystemNPM, []*Package{{Name: "endless", Version: "1"}})
	if err == nil {
		t.Fatalf("endless page tokens returned %v and no error", got)
	}

	if got != nil {
		t.Errorf("returned a partial result with the error: %v", got)
	}

	if !strings.Contains(err.Error(), "endless") {
		t.Errorf("error should name the package, got %v", err)
	}

	if c := n.Load(); c > 5 {
		t.Errorf("made %d requests with the cap at 5", c)
	}
}

func TestOSVQueryStopsOnARepeatedToken(t *testing.T) {
	lowerCaps(t, 5, 100)

	var n atomic.Int64

	srv, _ := batchServer(func(call int, qs []fakeBatchQuery, w http.ResponseWriter) {
		n.Add(1)

		token := "same"
		if call >= hardStop {
			token = ""
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{batchResult(token, "GHSA-A")}})
	})
	defer srv.Close()

	got, err := (&OSV{BaseURL: srv.URL, Client: srv.Client()}).Query(EcosystemNPM, []*Package{{Name: "looping", Version: "1"}})
	if err == nil || got != nil {
		t.Fatalf("a repeated token returned %v, %v", got, err)
	}

	if c := n.Load(); c > 3 {
		t.Errorf("made %d requests for a token that repeats", c)
	}
}

func TestOSVQueryFailsOnAWrongNumberOfResults(t *testing.T) {
	for name, results := range map[string][]any{
		"short": {batchResult("", "GHSA-A")},
		"long":  {batchResult("", "GHSA-A"), batchResult(""), batchResult("")},
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := batchServer(func(call int, qs []fakeBatchQuery, w http.ResponseWriter) {
				_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
			})
			defer srv.Close()

			got, err := (&OSV{BaseURL: srv.URL, Client: srv.Client()}).Query(EcosystemNPM,
				[]*Package{{Name: "pa", Version: "1"}, {Name: "pb", Version: "1"}})
			if err == nil || got != nil {
				t.Fatalf("%d results for 2 queries returned %v, %v", len(results), got, err)
			}

			if want := fmt.Sprintf("OSV returned %d results for 2 queries", len(results)); !strings.Contains(err.Error(), want) {
				t.Errorf("error %q should say %q", err, want)
			}
		})
	}
}

func TestOSVQueryFailsWhollyWhenAFollowUpFails(t *testing.T) {
	for name, follow := range map[string]func(w http.ResponseWriter){
		"http error":  func(w http.ResponseWriter) { http.Error(w, "boom", http.StatusInternalServerError) },
		"short reply": func(w http.ResponseWriter) { _ = json.NewEncoder(w).Encode(map[string]any{"results": []any{}}) },
	} {
		t.Run(name, func(t *testing.T) {
			srv, _ := batchServer(func(call int, qs []fakeBatchQuery, w http.ResponseWriter) {
				if call > 1 {
					follow(w)

					return
				}

				_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{batchResult("ta", "GHSA-A"), batchResult("", "GHSA-B")}})
			})
			defer srv.Close()

			got, err := (&OSV{BaseURL: srv.URL, Client: srv.Client()}).Query(EcosystemNPM,
				[]*Package{{Name: "pa", Version: "1"}, {Name: "pb", Version: "1"}})
			if err == nil || got != nil {
				t.Fatalf("a failed follow-up returned %v, %v", got, err)
			}
		})
	}
}

func TestOSVQueryAThirdPageStaysWithItsOwnPackage(t *testing.T) {
	srv, seen := batchServer(func(call int, qs []fakeBatchQuery, w http.ResponseWriter) {
		var results []any

		switch call {
		case 1:
			results = []any{batchResult("ta", "GHSA-A"), batchResult("", "GHSA-B"), batchResult("tc1", "GHSA-C")}
		case 2:
			results = []any{batchResult("", "GHSA-A2"), batchResult("tc2", "GHSA-C2")}
		case 3:
			results = []any{batchResult("", "GHSA-C3")}
		default:
			http.Error(w, "unexpected call", http.StatusTeapot)

			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	defer srv.Close()

	got, err := (&OSV{BaseURL: srv.URL, Client: srv.Client()}).Query(EcosystemNPM, []*Package{
		{Name: "pa", Version: "1"}, {Name: "pb", Version: "1"}, {Name: "pc", Version: "1"},
	})
	if err != nil {
		t.Fatal(err)
	}

	if len(*seen) != 3 {
		t.Fatalf("made %d querybatch calls, want 3", len(*seen))
	}

	third := (*seen)[2]
	if len(third) != 1 || third[0].Package.Name != "pc" || third[0].PageToken != "tc2" {
		t.Errorf("round 3 should hold only pc(tc2), got %+v", third)
	}

	for pkg, want := range map[string]string{
		"pa": "GHSA-A,GHSA-A2", "pb": "GHSA-B", "pc": "GHSA-C,GHSA-C2,GHSA-C3",
	} {
		if g := advIDs(got[pkg]); g != want {
			t.Errorf("%s advisories = %q, want %q", pkg, g, want)
		}
	}
}

func TestOSVQueryAllowsTheSameTokenForDifferentQueries(t *testing.T) {
	srv, _ := batchServer(func(call int, qs []fakeBatchQuery, w http.ResponseWriter) {
		var results []any

		switch call {
		case 1:
			results = []any{batchResult("same", "GHSA-A"), batchResult("", "GHSA-B"), batchResult("same", "GHSA-C")}
		case 2:
			results = []any{batchResult("", "GHSA-A2"), batchResult("", "GHSA-C2")}
		default:
			http.Error(w, "unexpected call", http.StatusTeapot)

			return
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"results": results})
	})
	defer srv.Close()

	got, err := (&OSV{BaseURL: srv.URL, Client: srv.Client()}).Query(EcosystemNPM, []*Package{
		{Name: "pa", Version: "1"}, {Name: "pb", Version: "1"}, {Name: "pc", Version: "1"},
	})
	if err != nil {
		t.Fatalf("one token string handed to two different queries is legitimate: %v", err)
	}

	if g := advIDs(got["pa"]); g != "GHSA-A,GHSA-A2" {
		t.Errorf("pa advisories = %q", g)
	}

	if g := advIDs(got["pc"]); g != "GHSA-C,GHSA-C2" {
		t.Errorf("pc advisories = %q", g)
	}
}
