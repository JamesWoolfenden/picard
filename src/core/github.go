package core

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// DefaultGitHubURL is the public GitHub REST API.
const DefaultGitHubURL = "https://api.github.com"

// GitHub is a minimal client for the Dependabot alerts API.
type GitHub struct {
	BaseURL string
	Token   string
	Client  *http.Client
}

// NewGitHub authenticates with GITHUB_TOKEN, else GH_TOKEN, else the GitHub CLI's
// (`gh auth token`). Listing alerts needs read access to them; dismissing needs write
// (the security_events scope, or a fine-grained token with Dependabot alerts read/write).
func NewGitHub() (*GitHub, error) {
	token := os.Getenv("GITHUB_TOKEN")
	if token == "" {
		token = os.Getenv("GH_TOKEN")
	}

	if token == "" {
		out, err := exec.Command("gh", "auth", "token").Output()
		if err != nil {
			return nil, fmt.Errorf("no GitHub token: set GITHUB_TOKEN or log in with `gh auth login`")
		}

		token = strings.TrimSpace(string(out))
	}

	return &GitHub{BaseURL: DefaultGitHubURL, Token: token, Client: &http.Client{Timeout: 30 * time.Second}}, nil
}

// Alert is one Dependabot alert.
type Alert struct {
	Number     int    `json:"number"`
	State      string `json:"state"`
	HTMLURL    string `json:"html_url"`
	Dependency struct {
		Package struct {
			Ecosystem string `json:"ecosystem"`
			Name      string `json:"name"`
		} `json:"package"`
		ManifestPath string `json:"manifest_path"`
		Scope        string `json:"scope"`
	} `json:"dependency"`
	SecurityAdvisory struct {
		GHSAID   string `json:"ghsa_id"`
		CVEID    string `json:"cve_id"`
		Summary  string `json:"summary"`
		Severity string `json:"severity"`
	} `json:"security_advisory"`
	SecurityVulnerability struct {
		VulnerableVersionRange string `json:"vulnerable_version_range"`
		FirstPatchedVersion    *struct {
			Identifier string `json:"identifier"`
		} `json:"first_patched_version"`
	} `json:"security_vulnerability"`
}

var nextLinkRe = regexp.MustCompile(`<([^>]+)>;\s*rel="next"`)

// Alerts lists a repository's Dependabot alerts in the given state (open, fixed,
// dismissed, auto_dismissed; "" for all), following pagination.
func (g *GitHub) Alerts(repo, state string) ([]Alert, error) {
	path, err := githubRepoPath(repo)
	if err != nil {
		return nil, err
	}

	url := fmt.Sprintf("%s/repos/%s/dependabot/alerts?per_page=100", g.BaseURL, path)
	if state != "" {
		url += "&state=" + neturl.QueryEscape(state)
	}

	return getAll[Alert](g, url)
}

// maxListPages caps how many pages getAll follows. GitHub returns at most 100 items a page, so
// 500 pages is 50,000 items: far more than a real repository's alerts or advisories, while a
// server that never stops sending a next link is stopped. A variable so tests can lower it.
var maxListPages = 500

// getAll GETs a list endpoint and follows its pagination. It fails, returning no partial list,
// if the server sends a next link it has sent before or more than maxListPages pages, so a
// caller never acts on a silently truncated list.
func getAll[T any](g *GitHub, url string) ([]T, error) {
	var all []T

	start := url
	seen := map[string]bool{}

	for pages := 0; url != ""; pages++ {
		if pages >= maxListPages {
			return nil, fmt.Errorf("listing %s: still more pages after %d; refusing to follow further", start, maxListPages)
		}

		if seen[url] {
			return nil, fmt.Errorf("listing %s: pagination loops back to %s", start, url)
		}

		seen[url] = true

		resp, err := g.do(http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}

		var page []T

		err = json.NewDecoder(resp.Body).Decode(&page)
		resp.Body.Close()

		if err != nil {
			return nil, fmt.Errorf("decoding %s: %w", url, err)
		}

		all = append(all, page...)

		url = ""
		if m := nextLinkRe.FindStringSubmatch(resp.Header.Get("Link")); m != nil {
			if err := sameOrigin(g.BaseURL, m[1]); err != nil {
				return nil, err
			}

			url = m[1]
		}
	}

	return all, nil
}

// sameOrigin refuses a pagination link that leaves the API host, so the token isn't sent elsewhere.
func sameOrigin(base, next string) error {
	b, err := neturl.Parse(base)
	if err != nil {
		return err
	}

	n, err := neturl.Parse(next)
	if err != nil {
		return fmt.Errorf("bad pagination link %q: %w", next, err)
	}

	if !strings.EqualFold(n.Scheme, b.Scheme) || !strings.EqualFold(n.Host, b.Host) {
		return fmt.Errorf("pagination link %q leaves %s; not following it with the token", next, b.Host)
	}

	return nil
}

// Dismiss closes an alert with one of Dependabot's reasons (fix_started, inaccurate,
// no_bandwidth, not_used, tolerable_risk) and a comment of at most 280 characters.
func (g *GitHub) Dismiss(repo string, number int, reason, comment string) error {
	if len(comment) > 280 {
		comment = comment[:277] + "..."
	}

	body, err := json.Marshal(map[string]string{
		"state": "dismissed", "dismissed_reason": reason, "dismissed_comment": comment,
	})
	if err != nil {
		return err
	}

	path, err := githubRepoPath(repo)
	if err != nil {
		return err
	}

	resp, err := g.do(http.MethodPatch, fmt.Sprintf("%s/repos/%s/dependabot/alerts/%d", g.BaseURL, path, number), body)
	if err != nil {
		return err
	}

	resp.Body.Close()

	return nil
}

// HTTPError is a GitHub API response with an error status.
type HTTPError struct {
	Method, URL string
	Status      int
	Message     string
	// Remaining, RetryAfter and Reset are the x-ratelimit-remaining, retry-after and
	// x-ratelimit-reset (epoch seconds) response headers, empty when GitHub sent none.
	Remaining, RetryAfter, Reset string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("%s %s: HTTP %d: %s", e.Method, e.URL, e.Status, e.Message)
}

// newHTTPError builds the error for an error response, reading its JSON {"message": ...}
// (scrubbed and cut short, since GitHub's text reaches the terminal) and its rate-limit
// headers. The caller closes the body.
func newHTTPError(method, url string, resp *http.Response) *HTTPError {
	var msg struct {
		Message string `json:"message"`
	}

	_ = json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&msg)

	text := scrub(msg.Message)
	if r := []rune(text); len(r) > 300 {
		text = string(r[:300]) + "…"
	}

	return &HTTPError{
		Method: method, URL: url, Status: resp.StatusCode, Message: text,
		Remaining:  strings.TrimSpace(resp.Header.Get("X-RateLimit-Remaining")),
		RetryAfter: strings.TrimSpace(resp.Header.Get("Retry-After")),
		Reset:      strings.TrimSpace(resp.Header.Get("X-RateLimit-Reset")),
	}
}

// rateLimited reports whether err is GitHub refusing a request because of a rate limit
// rather than a permission: a 403 or 429 with no requests remaining, a retry-after header
// (secondary limits) or a message that says so. GitHub answers 403 for both causes.
func rateLimited(err error) (*HTTPError, bool) {
	var he *HTTPError
	if !errors.As(err, &he) {
		return nil, false
	}

	if he.Status != http.StatusForbidden && he.Status != http.StatusTooManyRequests {
		return nil, false
	}

	limited := he.Remaining == "0" || he.RetryAfter != "" ||
		strings.Contains(strings.ToLower(he.Message), "rate limit")

	return he, limited
}

// resetHint says when the limit lifts, from retry-after or x-ratelimit-reset, or "" when
// GitHub didn't say.
func (e *HTTPError) resetHint(now time.Time) string {
	if n, err := strconv.Atoi(e.RetryAfter); err == nil && n >= 0 {
		return fmt.Sprintf("resets in %d seconds", n)
	}

	if n, err := strconv.ParseInt(e.Reset, 10, 64); err == nil && n > 0 {
		t := time.Unix(n, 0).UTC()
		if d := t.Sub(now); d > 0 {
			return fmt.Sprintf("resets at %s, in %d seconds", t.Format("15:04:05 MST"), int(d.Seconds()))
		}

		return "resets at " + t.Format("15:04:05 MST")
	}

	return ""
}

func (g *GitHub) do(method, url string, body []byte) (*http.Response, error) {
	req, err := http.NewRequest(method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("Authorization", "Bearer "+g.Token)

	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := g.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, url, err)
	}

	if resp.StatusCode >= 300 {
		he := newHTTPError(method, url, resp)
		resp.Body.Close()

		return nil, he
	}

	return resp, nil
}

// RepoFromGit is the owner/name of a checkout's origin remote on GitHub.
func RepoFromGit(dir string) (string, error) {
	r, err := RemoteFromGit(dir)
	if err != nil {
		return "", err
	}

	if !r.GitHub() {
		return "", fmt.Errorf("origin of %s isn't a GitHub repository - pass --repo owner/name", dir)
	}

	return r.Path, nil
}
