package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func patchClient(fail bool, body string) *http.Client {
	return &http.Client{Transport: roundTripFunc(func(*http.Request) (*http.Response, error) {
		if fail {
			return nil, errors.New("network down")
		}

		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(body))}, nil
	})}
}

func TestCacheKeyIncludesEvidenceAndPatch(t *testing.T) {
	calls := 0
	cache := &CachedAssessor{Inner: countingAssessor{calls: &calls}, Path: filepath.Join(t.TempDir(), "c.json")}
	base := AssessInput{Package: "locks", Version: "1", Advisory: Advisory{ID: "A"}, Evidence: "no coverage", FixPatch: "p1"}

	ask := func(in AssessInput) {
		t.Helper()

		if _, err := cache.Assess(context.Background(), in); err != nil {
			t.Fatal(err)
		}
	}

	ask(base)
	ask(base)

	if calls != 1 {
		t.Fatalf("identical inputs: inner called %d times, want 1", calls)
	}

	changed := base
	changed.Evidence = "functions called: acquire"
	ask(changed)

	if calls != 2 {
		t.Errorf("different Evidence: inner called %d times in total, want 2", calls)
	}

	changed = base
	changed.FixPatch = "p2"
	ask(changed)

	if calls != 3 {
		t.Errorf("different FixPatch: inner called %d times in total, want 3", calls)
	}

	if len(cache.entries) != 3 {
		t.Errorf("cache holds %d entries, want 3 separate ones", len(cache.entries))
	}
}

func TestOldSchemeCacheEntriesAreNeverUsedAndTheFileLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	old := `{"A|locks|1|` + (*Deployment)(nil).Hash() + `|count": {"affects": "code", "applies": "no"}}`

	if err := os.WriteFile(path, []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}

	calls := 0
	cache := &CachedAssessor{Inner: countingAssessor{calls: &calls}, Path: path}

	a, err := cache.Assess(context.Background(), AssessInput{Package: "locks", Version: "1", Advisory: Advisory{ID: "A"}})
	if err != nil || a == nil {
		t.Fatalf("Assess = %v, %v", a, err)
	}

	if calls != 1 || a.Applies == "no" {
		t.Errorf("old-scheme entry was trusted: calls=%d applies=%q", calls, a.Applies)
	}
}

func assessOnce(t *testing.T, cache *CachedAssessor, client *http.Client, refs []string) {
	t.Helper()

	findings := []Finding{{Package: "locks", Version: "1", Shipped: true,
		Advisories: []Advisory{{ID: "A", FixRefs: refs}}}}

	assess(findings, cache, nil, client)
}

const fixRef = "https://github.com/o/r/commit/abcdef1"

func TestFailedPatchFetchIsAssessedButNotCached(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	calls := 0
	cache := &CachedAssessor{Inner: countingAssessor{calls: &calls}, Path: path}

	assessOnce(t, cache, patchClient(true, ""), []string{fixRef})

	if calls != 1 {
		t.Fatalf("a failed fetch must still be assessed once, inner called %d times", calls)
	}

	if _, err := os.Stat(path); err == nil {
		t.Errorf("cache file written after a failed patch fetch")
	}

	assessOnce(t, cache, patchClient(true, ""), []string{fixRef})

	if calls != 2 {
		t.Errorf("failed-fetch verdict was reused: inner called %d times in total, want 2", calls)
	}

	// The fetch recovers: assessed with the patch, then cached under that patch.
	assessOnce(t, cache, patchClient(false, "diff"), []string{fixRef})
	assessOnce(t, cache, patchClient(false, "diff"), []string{fixRef})

	if calls != 3 {
		t.Errorf("after recovery inner called %d times in total, want 3 (one new, one cached)", calls)
	}
}

func TestAbsentPatchIsCached(t *testing.T) {
	path := filepath.Join(t.TempDir(), "c.json")
	calls := 0
	cache := &CachedAssessor{Inner: countingAssessor{calls: &calls}, Path: path}

	assessOnce(t, cache, patchClient(true, ""), nil)
	assessOnce(t, cache, patchClient(true, ""), []string{"https://example.com/not-a-github-fix"})

	if calls != 1 {
		t.Errorf("advisory with no patch: inner called %d times, want 1 (cached)", calls)
	}

	if _, err := os.Stat(path); err != nil {
		t.Errorf("cache file not written for an absent patch: %v", err)
	}
}
