package core

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// settingsFake answers the two settings endpoints with the given status, headers and message,
// and an empty list for everything else.
func settingsFake(t *testing.T, status int, header map[string]string, message string) *GitHub {
	t.Helper()

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/o/r/vulnerability-alerts", "/repos/o/r/automated-security-fixes":
			for k, v := range header {
				w.Header().Set(k, v)
			}

			w.WriteHeader(status)
			_, _ = w.Write([]byte(`{"message":"` + message + `"}`))
		case "/repos/o/r/pulls", "/repos/o/r/dependabot/alerts":
			_, _ = w.Write([]byte(`[]`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)

	return &GitHub{BaseURL: server.URL, Client: server.Client()}
}

func TestSettingsRateLimitIsNotAPermissionProblem(t *testing.T) {
	reset := strconv.FormatInt(time.Now().Add(90*time.Second).Unix(), 10)

	for _, tc := range []struct {
		name    string
		status  int
		header  map[string]string
		message string
	}{
		{"primary", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset}, "API rate limit exceeded for user ID 1."},
		{"secondary", 403, map[string]string{"Retry-After": "60"}, "You have exceeded a secondary rate limit."},
		{"message only", 403, nil, "API Rate Limit exceeded"},
		{"429", 429, map[string]string{"Retry-After": "30"}, "Too many requests"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, err := CheckDependabotSettings(settingsFake(t, tc.status, tc.header, tc.message), "o/r", t.TempDir())
			if err != nil {
				t.Fatalf("a rate limit on the settings endpoints should not be fatal: %v", err)
			}

			for _, name := range []string{"Dependabot alerts", "Dependabot security updates"} {
				c := checkNamed(s, name)
				if c == nil || c.OK || !c.Unknown {
					t.Fatalf("%s should be unknown, got %+v", name, c)
				}

				if !strings.Contains(c.Problem, "rate limit was reached") || strings.Contains(c.Problem, "lacks permission") {
					t.Errorf("%s problem = %q, want the rate-limit wording", name, c.Problem)
				}

				if !strings.Contains(c.Fix, "wait for the limit to reset") || strings.Contains(c.Fix, "give the token") {
					t.Errorf("%s fix = %q, want to wait, not to change the token", name, c.Fix)
				}
			}
		})
	}
}

func TestSettingsPermission403StaysAPermissionProblem(t *testing.T) {
	g := settingsFake(t, 403, map[string]string{"X-RateLimit-Remaining": "4999"}, "Resource not accessible by integration")

	s, err := CheckDependabotSettings(g, "o/r", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}

	for name, fix := range map[string]string{
		"Dependabot alerts":           "give the token Dependabot alerts (read) access",
		"Dependabot security updates": "give the token administration (read) access",
	} {
		c := checkNamed(s, name)
		if c == nil || !strings.Contains(c.Problem, "the token lacks permission") || c.Fix != fix {
			t.Errorf("%s = %+v, want the permission wording and fix %q", name, c, fix)
		}
	}
}

func TestRateLimitedDetection(t *testing.T) {
	for _, tc := range []struct {
		name string
		he   HTTPError
		want bool
	}{
		{"403 remaining 0", HTTPError{Status: 403, Remaining: "0"}, true},
		{"403 retry-after", HTTPError{Status: 403, RetryAfter: "60", Message: "You have exceeded a secondary rate limit"}, true},
		{"403 message", HTTPError{Status: 403, Message: "API rate limit exceeded"}, true},
		{"429", HTTPError{Status: 429, RetryAfter: "5"}, true},
		{"403 permission", HTTPError{Status: 403, Remaining: "10", Message: "Resource not accessible by integration"}, false},
		{"500 remaining 0", HTTPError{Status: 500, Remaining: "0"}, false},
	} {
		if _, got := rateLimited(&tc.he); got != tc.want {
			t.Errorf("%s: rateLimited = %v, want %v", tc.name, got, tc.want)
		}
	}
}

func TestRateLimitResetHint(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)

	if got := (&HTTPError{RetryAfter: "60"}).resetHint(now); got != "resets in 60 seconds" {
		t.Errorf("retry-after hint = %q", got)
	}

	got := (&HTTPError{Reset: strconv.FormatInt(now.Add(90*time.Second).Unix(), 10)}).resetHint(now)
	if !strings.Contains(got, "resets at") || !strings.Contains(got, "in 90 seconds") {
		t.Errorf("reset hint = %q", got)
	}

	if got := (&HTTPError{}).resetHint(now); got != "" {
		t.Errorf("no headers should give no hint, got %q", got)
	}
}

func TestPlanScorecardRateLimitNote(t *testing.T) {
	for name, tc := range map[string]struct {
		header  map[string]string
		message string
		want    string
	}{
		"rate limit": {map[string]string{"X-RateLimit-Remaining": "0"}, "API rate limit exceeded", "rate limit was reached"},
		"permission": {nil, "Resource not accessible by integration", "needs the security_events scope"},
	} {
		t.Run(name, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				for k, v := range tc.header {
					w.Header().Set(k, v)
				}

				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"message":"` + tc.message + `"}`))
			}))
			defer server.Close()

			plan, err := PlanScorecard(&GitHub{BaseURL: server.URL, Client: server.Client()}, DependabotOptions{Repo: "o/r"})
			if err != nil {
				t.Fatal(err)
			}

			if !strings.Contains(plan.Note, tc.want) || !strings.Contains(plan.Note, tc.message) {
				t.Errorf("note = %q, want %q and GitHub's message", plan.Note, tc.want)
			}
		})
	}
}

func checkNamed(s *DependabotSettings, name string) *SettingCheck {
	for i := range s.Checks {
		if s.Checks[i].Check == name {
			return &s.Checks[i]
		}
	}

	return nil
}
