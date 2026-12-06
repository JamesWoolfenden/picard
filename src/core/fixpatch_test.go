package core

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
)

// patchFake is a transport that answers by URL and records every request it is asked for.
type patchFake struct {
	mu       sync.Mutex
	requests []*http.Request
	answer   func(r *http.Request) (*http.Response, error)
}

func (p *patchFake) client() *http.Client {
	return &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		p.mu.Lock()
		p.requests = append(p.requests, r)
		p.mu.Unlock()

		return p.answer(r)
	})}
}

func (p *patchFake) urls() []string {
	var out []string
	for _, r := range p.requests {
		out = append(out, r.URL.String())
	}

	return out
}

func reply(code int, body string) (*http.Response, error) {
	return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(body))}, nil
}

type failingBody struct{}

func (failingBody) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestFetchFixPatchFetchesAGitHubCommitOrPullAsADotPatch(t *testing.T) {
	for _, ref := range []string{
		"https://github.com/psf/requests/commit/6e5b15d542a4e85945fd72066bb6cecbc3a82191",
		"https://github.com/psf/requests/commit/abc1234",
		"https://github.com/psf/requests/pull/6655",
		"https://github.com/psf/requests/pull/6655/", // a trailing slash is dropped before .patch is added
	} {
		fake := &patchFake{answer: func(*http.Request) (*http.Response, error) { return reply(200, "diff --git a/x b/x\n") }}

		patch, failed := fetchFixPatch(fake.client(), []string{ref})
		if patch != "diff --git a/x b/x\n" || failed {
			t.Errorf("%s: got %q, failed=%v", ref, patch, failed)
		}

		if want := strings.TrimSuffix(ref, "/") + ".patch"; len(fake.requests) != 1 || fake.requests[0].URL.String() != want {
			t.Errorf("%s: requested %v, want exactly %s", ref, fake.urls(), want)
		}

		if got := FetchFixPatch(fake.client(), []string{ref}); got != patch {
			t.Errorf("%s: FetchFixPatch = %q, want the same patch", ref, got)
		}
	}
}

func TestFetchFixPatchOnlyFetchesTheFirstUsableReference(t *testing.T) {
	fake := &patchFake{answer: func(*http.Request) (*http.Response, error) { return reply(200, "first") }}

	patch, _ := fetchFixPatch(fake.client(), []string{
		"https://example.com/advisory",
		"https://github.com/o/r/commit/abc1234",
		"https://github.com/o/r/pull/7",
	})

	if patch != "first" || len(fake.requests) != 1 || fake.requests[0].URL.Path != "/o/r/commit/abc1234.patch" {
		t.Errorf("patch %q from %v, want one request for the commit", patch, fake.urls())
	}
}

func TestFetchFixPatchFailsOnlyWhenEveryFetchFailed(t *testing.T) {
	refs := []string{"https://github.com/o/r/commit/abc1234", "https://github.com/o/r/pull/7"}

	cases := []struct {
		name       string
		answer     func(r *http.Request) (*http.Response, error)
		wantPatch  string
		wantFailed bool
		wantReqs   int
	}{
		{"first not 200, second ok", func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "/commit/") {
				return reply(404, "not found")
			}

			return reply(200, "from the pull")
		}, "from the pull", false, 2},
		{"first errors, second ok", func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "/commit/") {
				return nil, errors.New("network down")
			}

			return reply(200, "from the pull")
		}, "from the pull", false, 2},
		{"every fetch non-200", func(*http.Request) (*http.Response, error) { return reply(500, "boom") }, "", true, 2},
		{"every fetch errors", func(*http.Request) (*http.Response, error) { return nil, errors.New("down") }, "", true, 2},
		{"a 200 whose body breaks, then a 403", func(r *http.Request) (*http.Response, error) {
			if strings.Contains(r.URL.Path, "/commit/") {
				return &http.Response{StatusCode: 200, Body: io.NopCloser(failingBody{})}, nil
			}

			return reply(403, "rate limited")
		}, "", true, 2},
		{"an error body is never returned as a patch", func(*http.Request) (*http.Response, error) { return reply(404, "<html>Not Found</html>") }, "", true, 2},
	}

	for _, c := range cases {
		fake := &patchFake{answer: c.answer}

		patch, failed := fetchFixPatch(fake.client(), refs)
		if patch != c.wantPatch || failed != c.wantFailed || len(fake.requests) != c.wantReqs {
			t.Errorf("%s: patch %q failed=%v after %d requests, want %q failed=%v after %d",
				c.name, patch, failed, len(fake.requests), c.wantPatch, c.wantFailed, c.wantReqs)
		}
	}
}

func TestFetchFixPatchCapsTheBodyAtTwoFiftySixKiB(t *testing.T) {
	const limit = 256 * 1024

	for _, c := range []struct{ size, want int }{
		{100, 100},
		{limit - 1, limit - 1},
		{limit, limit},
		{limit + 1, limit},
		{limit * 4, limit},
	} {
		body := strings.Repeat("+", c.size)
		fake := &patchFake{answer: func(*http.Request) (*http.Response, error) { return reply(200, body) }}

		patch, failed := fetchFixPatch(fake.client(), []string{"https://github.com/o/r/commit/abc1234"})
		if failed || len(patch) != c.want {
			t.Errorf("body of %d bytes: got %d bytes, failed=%v, want %d and not failed", c.size, len(patch), failed, c.want)
		}
	}
}

// Only https://github.com is ever contacted: every lookalike is skipped without a request,
// and a ref that is not a patch candidate is "absent" (failed=false), not a failed fetch.
func TestFetchFixPatchNeverContactsALookalikeHost(t *testing.T) {
	lookalikes := []string{
		"https://github.com.evil.example/o/r/commit/abc1234",
		"https://githubXcom/o/r/commit/abc1234",
		"https://github.com@evil.example/o/r/commit/abc1234",
		"https://github.com:pw@evil.example/o/r/commit/abc1234",
		"https://evil.example/https://github.com/o/r/commit/abc1234",
		"https://GITHUB.COM/o/r/commit/abc1234",
		"https://GitHub.com/o/r/pull/7",
		"http://github.com/o/r/commit/abc1234",
		"//github.com/o/r/commit/abc1234",
		"https://github.com:8443/o/r/commit/abc1234",
		"https://gist.github.com/o/r/commit/abc1234",
		"https://www.github.com/o/r/commit/abc1234",
		"https://github.com/o/r/commit/abc1234/../../../../etc/passwd",
		"https://github.com/o/r/../../evil/commit/abc1234",
		"https://github.com/o/r/commit/abc1234?host=evil.example",
		"https://github.com/o/r/commit/abc1234#frag",
		"https://github.com/o/r/commit/abc1234\nhttps://evil.example/",
		"https://github.com/o/r/commit/abc123",
		"https://github.com/o/r/pull/7/files",
		"https://github.com/o/r/issues/7",
		"https://raw.githubusercontent.com/o/r/abc1234/x.patch",
		"",
	}

	for _, ref := range lookalikes {
		fake := &patchFake{answer: func(*http.Request) (*http.Response, error) { return reply(200, "should never be fetched") }}

		patch, failed := fetchFixPatch(fake.client(), []string{ref})
		if len(fake.requests) != 0 {
			t.Errorf("%q: made requests %v", ref, fake.urls())
		}

		if patch != "" || failed {
			t.Errorf("%q: got %q failed=%v, want empty and not failed (absent, not a failed fetch)", ref, patch, failed)
		}
	}

	// All of them together, in front of one real reference, still reach only github.com.
	fake := &patchFake{answer: func(*http.Request) (*http.Response, error) { return reply(200, "real") }}

	patch, failed := fetchFixPatch(fake.client(), append(append([]string(nil), lookalikes...), "https://github.com/o/r/pull/9"))
	if patch != "real" || failed || len(fake.requests) != 1 || fake.requests[0].URL.Host != "github.com" {
		t.Errorf("got %q failed=%v from %v, want the real pull fetched alone", patch, failed, fake.urls())
	}

	// A "." or ".." owner segment still matches the pattern, but the host cannot change.
	fake = &patchFake{answer: func(*http.Request) (*http.Response, error) { return reply(200, "x") }}
	fetchFixPatch(fake.client(), []string{"https://github.com/../r/commit/abcdef1"})

	for _, r := range fake.requests {
		if r.URL.Scheme != "https" || r.URL.Host != "github.com" {
			t.Errorf("dot segments moved the request off github.com: %s", r.URL)
		}
	}
}

func TestFetchFixPatchWithNoUsableReferencesIsEmptyAndNotFailed(t *testing.T) {
	for _, refs := range [][]string{nil, {}, {"https://nvd.nist.gov/vuln/detail/CVE-2024-1"}} {
		fake := &patchFake{answer: func(*http.Request) (*http.Response, error) { return reply(200, "x") }}

		patch, failed := fetchFixPatch(fake.client(), refs)
		if patch != "" || failed || len(fake.requests) != 0 {
			t.Errorf("%v: got %q failed=%v after %d requests", refs, patch, failed, len(fake.requests))
		}

		if got := FetchFixPatch(fake.client(), refs); got != "" {
			t.Errorf("%v: FetchFixPatch = %q", refs, got)
		}
	}
}

// The request is a plain GET of <url>.patch with no credentials: a GITHUB_TOKEN in the
// environment (picard reads one for the GitHub API) must not travel with it, and nothing but
// the one github.com URL is asked for.
func TestFetchFixPatchSendsNoCredentials(t *testing.T) {
	t.Setenv("GITHUB_TOKEN", "ghp_secret")
	t.Setenv("GH_TOKEN", "ghp_secret")

	fake := &patchFake{answer: func(*http.Request) (*http.Response, error) { return reply(200, "diff") }}

	fetchFixPatch(fake.client(), []string{
		"https://github.com.evil.example/o/r/commit/abc1234",
		"https://github.com/o/r/commit/abc1234",
	})

	if len(fake.requests) != 1 {
		t.Fatalf("requests = %v, want one", fake.urls())
	}

	r := fake.requests[0]
	if r.Method != http.MethodGet || r.URL.Host != "github.com" || !strings.HasSuffix(r.URL.Path, ".patch") {
		t.Errorf("request = %s %s, want GET of a github.com .patch", r.Method, r.URL)
	}

	for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "X-Github-Token"} {
		if v := r.Header.Get(h); v != "" {
			t.Errorf("request carries %s: %q", h, v)
		}
	}

	for k, vs := range r.Header {
		if strings.Contains(strings.Join(vs, ","), "ghp_secret") {
			t.Errorf("header %s leaks the token: %v", k, vs)
		}
	}
}
