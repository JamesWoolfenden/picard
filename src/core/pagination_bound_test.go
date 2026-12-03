package core

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// hardStop is how many requests a fake server answers before it returns a final page, so a
// missing guard fails an assertion instead of hanging the test.
const hardStop = 2000

func lowerCaps(t *testing.T, gh, osv int) {
	t.Helper()

	oldGH, oldOSV := maxListPages, maxOSVHistoryPages
	maxListPages, maxOSVHistoryPages = gh, osv

	t.Cleanup(func() { maxListPages, maxOSVHistoryPages = oldGH, oldOSV })
}

func TestGetAllStopsOnEndlessNextLinks(t *testing.T) {
	lowerCaps(t, 5, 5)

	var n atomic.Int64

	var srv *httptest.Server

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := n.Add(1)
		if c < hardStop {
			w.Header().Set("Link", fmt.Sprintf(`<%s/list?page=%d>; rel="next"`, srv.URL, c+1))
		}

		_, _ = w.Write([]byte(`[{"number":1}]`))
	}))
	defer srv.Close()

	gh := &GitHub{BaseURL: srv.URL, Client: srv.Client()}

	all, err := getAll[Alert](gh, srv.URL+"/list")
	if err == nil {
		t.Fatalf("endless next links returned %d items and no error", len(all))
	}

	if all != nil {
		t.Errorf("an error must not come with a partial list, got %d items", len(all))
	}

	if !strings.Contains(err.Error(), "/list") || !strings.Contains(err.Error(), "5") {
		t.Errorf("error should name the endpoint and the limit, got %v", err)
	}

	if got := n.Load(); got > 5 {
		t.Errorf("made %d requests with the cap at 5", got)
	}
}

func TestGetAllStopsWhenNextLinkLoopsBack(t *testing.T) {
	lowerCaps(t, 100, 100)

	var n atomic.Int64

	var srv *httptest.Server

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if n.Add(1) < hardStop {
			w.Header().Set("Link", fmt.Sprintf(`<%s/list?page=2>; rel="next"`, srv.URL))
		}

		_, _ = w.Write([]byte(`[{"number":1}]`))
	}))
	defer srv.Close()

	gh := &GitHub{BaseURL: srv.URL, Client: srv.Client()}

	if _, err := getAll[Alert](gh, srv.URL+"/list?page=2"); err == nil {
		t.Fatal("a next link pointing back at the same page returned no error")
	}

	if got := n.Load(); got > 2 {
		t.Errorf("made %d requests for a link that loops straight back", got)
	}
}

func TestGetAllStillReturnsEveryPageOfALegitimateList(t *testing.T) {
	lowerCaps(t, 5, 5)

	var srv *httptest.Server

	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Query().Get("page") {
		case "":
			w.Header().Set("Link", fmt.Sprintf(`<%s/list?page=2>; rel="next"`, srv.URL))
			_, _ = w.Write([]byte(`[{"number":1}]`))
		case "2":
			w.Header().Set("Link", fmt.Sprintf(`<%s/list?page=3>; rel="next"`, srv.URL))
			_, _ = w.Write([]byte(`[{"number":2}]`))
		default:
			_, _ = w.Write([]byte(`[{"number":3}]`))
		}
	}))
	defer srv.Close()

	gh := &GitHub{BaseURL: srv.URL, Client: srv.Client()}

	all, err := getAll[Alert](gh, srv.URL+"/list")
	if err != nil {
		t.Fatal(err)
	}

	if len(all) != 3 || all[0].Number != 1 || all[2].Number != 3 {
		t.Errorf("want alerts 1,2,3, got %+v", all)
	}
}

// osvPagingServer answers querybatch with token(c) for the c-th request (empty ends the paging).
func osvPagingServer(n *atomic.Int64, token func(c int64) string) *httptest.Server {
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c := n.Add(1)

		res := map[string]any{"vulns": []map[string]string{{"id": fmt.Sprintf("GHSA-%d", c)}}}
		if c < hardStop {
			res["next_page_token"] = token(c)
		}

		_ = json.NewEncoder(w).Encode(map[string]any{"results": []any{res}})
	}))
}

func TestOSVHistoryStopsOnEndlessFreshTokens(t *testing.T) {
	lowerCaps(t, 5, 5)

	var n atomic.Int64

	srv := osvPagingServer(&n, func(c int64) string { return fmt.Sprintf("tok-%d", c) })
	defer srv.Close()

	o := &OSV{BaseURL: srv.URL, Client: srv.Client()}

	hist, err := o.History(EcosystemPyPI, []string{"endless"})
	if err == nil {
		t.Fatalf("endless page tokens returned %v and no error", hist)
	}

	if !strings.Contains(err.Error(), "endless") || !strings.Contains(err.Error(), "5") {
		t.Errorf("error should name the package and the limit, got %v", err)
	}

	if got := n.Load(); got > 5 {
		t.Errorf("made %d requests with the cap at 5", got)
	}
}

func TestOSVHistoryStopsOnARepeatedToken(t *testing.T) {
	lowerCaps(t, 5, 100)

	var n atomic.Int64

	srv := osvPagingServer(&n, func(int64) string { return "same" })
	defer srv.Close()

	o := &OSV{BaseURL: srv.URL, Client: srv.Client()}

	if _, err := o.History(EcosystemPyPI, []string{"looping"}); err == nil {
		t.Fatal("a repeated page token returned no error")
	}

	if got := n.Load(); got > 3 {
		t.Errorf("made %d requests for a token that repeats", got)
	}
}

func TestOSVHistoryIDsStillReturnsEveryPageOfALegitimateList(t *testing.T) {
	lowerCaps(t, 5, 5)

	var n atomic.Int64

	srv := osvPagingServer(&n, func(c int64) string {
		if c >= 3 {
			return ""
		}

		return fmt.Sprintf("tok-%d", c)
	})
	defer srv.Close()

	o := &OSV{BaseURL: srv.URL, Client: srv.Client()}

	ids, err := o.historyIDs(EcosystemPyPI, []string{"pkg"})
	if err != nil {
		t.Fatal(err)
	}

	if got := strings.Join(ids["pkg"], ","); got != "GHSA-1,GHSA-2,GHSA-3" {
		t.Errorf("want all three pages, got %q", got)
	}
}
