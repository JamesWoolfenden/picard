package core

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseRemoteValidatesThePath(t *testing.T) {
	valid := map[string]Remote{
		"https://github.com/owner/name":                   {"github.com", "owner/name"},
		"https://github.com/owner/name.git":               {"github.com", "owner/name"},
		"https://github.com/owner/name/":                  {"github.com", "owner/name"},
		"git@github.com:owner/name.git":                   {"github.com", "owner/name"},
		"ssh://git@github.com:22/owner/name.git":          {"github.com", "owner/name"},
		"https://github.com/my-org/my_repo.js":            {"github.com", "my-org/my_repo.js"},
		"https://gitlab.com/group/sub/deep/project.git":   {"gitlab.com", "group/sub/deep/project"},
		"git@gitlab.example.com:group/sub/project.git":    {"gitlab.example.com", "group/sub/project"},
		"ssh://git@gitlab.example.com:2222/g/p/q.git/":    {"gitlab.example.com", "g/p/q"},
		"https://gitlab.example.com:8443/group/project":   {"gitlab.example.com", "group/project"},
		"https://token:x@gitlab.example.com/group/p.git/": {"gitlab.example.com", "group/p"},
	}

	for remote, want := range valid {
		if got, ok := ParseRemote(remote); !ok || got != want {
			t.Errorf("ParseRemote(%q) = %+v, %v, want %+v", remote, got, ok, want)
		}
	}

	invalid := []string{
		"https://github.com/owner/name/../../orgs/x",
		"https://github.com/owner/../name",
		"https://github.com/./name",
		"https://github.com/owner/name/..",
		"https://github.com//name",
		"https://github.com/owner//name",
		"https://github.com/owner/name?x=1",
		"https://github.com/owner/name#frag",
		"https://github.com/owner/%2e%2e/name",
		"https://github.com/owner/na%2Fme",
		"https://github.com/owner/na me",
		"https://github.com/owner/name\nx",
		"https://github.com/owner/na\x00me",
		`https://github.com/owner\name`,
		"https://github.com/owner/name/extra",
		"https://github.com/onlyone",
		"git@github.com:owner/name/../../orgs/x",
		"https://github.com/аwner/name",
		"https://github.com/owner/näme",
		"https://gitlab.example.com/group/../project",
		"https://gitlab.example.com/group//project",
		"https://gitlab.example.com/group/p?x=1",
		"https://gitlab.example.com/onlyone",
	}

	for _, bad := range invalid {
		if got, ok := ParseRemote(bad); ok {
			t.Errorf("ParseRemote(%q) = %+v, want no match", bad, got)
		}
	}
}

func TestValidRepoPath(t *testing.T) {
	for _, tc := range []struct {
		host, path string
		ok         bool
	}{
		{"github.com", "owner/name", true},
		{"github.com", "o/r.git-x_1", true},
		{"github.com", "owner/name/extra", false},
		{"github.com", "owner", false},
		{"github.com", "", false},
		{"github.com", "owner/..", false},
		{"github.com", "../name", false},
		{"github.com", "owner/.", false},
		{"github.com", "owner/name?x", false},
		{"github.com", "owner/name#x", false},
		{"github.com", "owner/%2e%2e", false},
		{"github.com", "owner/a b", false},
		{"github.com", "owner/a\tb", false},
		{"github.com", `owner\name`, false},
		{"github.com", "/owner/name", false},
		{"gitlab.com", "g/s/s2/p", true},
		{"gitlab.com", "g/p", true},
		{"gitlab.com", "p", false},
		{"gitlab.com", "g/../p", false},
		{"gitlab.com", "g//p", false},
	} {
		if err := ValidRepoPath(tc.host, tc.path); (err == nil) != tc.ok {
			t.Errorf("ValidRepoPath(%q, %q) = %v, want ok=%v", tc.host, tc.path, err, tc.ok)
		}
	}
}

// A hostile repository path reaches the GitHub client from --repo or an origin remote. Every
// token-bearing entry point must refuse it before sending a request.
func TestGitHubClientRefusesHostileRepoBeforeAnyRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Errorf("request reached the server: %s %s", r.Method, r.URL.String())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("[]"))
	}))
	defer server.Close()

	gh := &GitHub{BaseURL: server.URL, Token: "secret", Client: server.Client()}

	for _, repo := range []string{
		"owner/name/../../orgs/x",
		"owner/name?per_page=1",
		"owner/name#x",
		"owner/%2e%2e/x",
		"owner/a b",
		"owner",
		"a/b/c",
	} {
		if _, err := gh.Alerts(repo, "open"); err == nil {
			t.Errorf("Alerts(%q) returned no error", repo)
		}

		if err := gh.Dismiss(repo, 1, "not_used", "x"); err == nil {
			t.Errorf("Dismiss(%q) returned no error", repo)
		}

		if _, err := gh.ScorecardAlerts(repo); err == nil {
			t.Errorf("ScorecardAlerts(%q) returned no error", repo)
		}

		if err := gh.DismissCodeScanning(repo, 1, "won't fix", "x"); err == nil {
			t.Errorf("DismissCodeScanning(%q) returned no error", repo)
		}

		if _, err := CheckDependabotSettings(gh, repo, t.TempDir()); err == nil {
			t.Errorf("CheckDependabotSettings(%q) returned no error", repo)
		}

		if _, err := TriagePRs(gh, repo, t.TempDir(), nil, Options{}); err == nil {
			t.Errorf("TriagePRs(%q) returned no error", repo)
		}

		if _, err := GatherReports(gh, ReportsOptions{Repo: repo}); err == nil {
			t.Errorf("GatherReports(%q) returned no error", repo)
		}
	}
}

func TestAlertsKeepsValidURLsAndEscapesState(t *testing.T) {
	var got string

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r.URL.RequestURI()
		_, _ = w.Write([]byte("[]"))
	}))
	defer server.Close()

	gh := &GitHub{BaseURL: server.URL, Client: server.Client()}

	if _, err := gh.Alerts("my-org/repo.js", "auto_dismissed"); err != nil {
		t.Fatal(err)
	}

	if want := "/repos/my-org/repo.js/dependabot/alerts?per_page=100&state=auto_dismissed"; got != want {
		t.Errorf("request = %q, want %q", got, want)
	}

	if _, err := gh.Alerts("o/r", "open&per_page=1"); err != nil {
		t.Fatal(err)
	}

	if strings.Count(got, "&per_page=") != 0 || strings.Count(got, "?per_page=100") != 1 || !strings.HasSuffix(got, "&state=open%26per_page%3D1") {
		t.Errorf("state injected a query parameter: %q", got)
	}
}
