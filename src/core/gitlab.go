package core

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	neturl "net/url"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// GitLab is a minimal GraphQL client for a GitLab instance, gitlab.com or self-managed.
type GitLab struct {
	// BaseURL is the instance, e.g. https://gitlab.example.com.
	BaseURL string
	Token   string
	Client  *http.Client
}

// tokenHostTrusted reports whether GITLAB_TOKEN may be sent to host: gitlab.com, or the host
// the user named in GITLAB_HOST. The host comes from a checkout's origin remote, which is
// untrusted input, so the environment token must not follow it anywhere else.
func tokenHostTrusted(host string) bool {
	host = strings.ToLower(host)
	if host == "gitlab.com" {
		return true
	}

	named := strings.ToLower(strings.TrimSpace(os.Getenv("GITLAB_HOST")))
	named = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(named, "https://"), "http://"), "/")

	return named != "" && host == named
}

// NewGitLab authenticates with GITLAB_TOKEN (only for gitlab.com or the GITLAB_HOST named
// host), else the token glab has stored for the host (`glab auth login --hostname <host>`).
// The setup check needs read_api.
func NewGitLab(host string) (*GitLab, error) {
	token := ""
	if tokenHostTrusted(host) {
		token = os.Getenv("GITLAB_TOKEN")
	}

	if token == "" {
		out, err := exec.Command("glab", "config", "get", "token", "--host", host).Output()
		if err == nil {
			token = strings.TrimSpace(string(out))
		}
	}

	if token == "" {
		return nil, fmt.Errorf("no GitLab token for %s: set GITLAB_TOKEN (sent only to gitlab.com or the host named in GITLAB_HOST) or log in with `glab auth login --hostname %s`", host, host)
	}

	return &GitLab{BaseURL: "https://" + host, Token: token, Client: &http.Client{Timeout: 30 * time.Second}}, nil
}

// graphql runs a query and decodes its data into v.
func (g *GitLab) graphql(query string, vars map[string]any, v any) error {
	body, err := json.Marshal(map[string]any{"query": query, "variables": vars})
	if err != nil {
		return err
	}

	url := g.BaseURL + "/api/graphql"

	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+g.Token)

	resp, err := g.Client.Do(req)
	if err != nil {
		return fmt.Errorf("POST %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 300 {
		return fmt.Errorf("POST %s: HTTP %d", url, resp.StatusCode)
	}

	var out struct {
		Data   json.RawMessage `json:"data"`
		Errors []struct {
			Message string `json:"message"`
		} `json:"errors"`
	}

	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return fmt.Errorf("decoding %s: %w", url, err)
	}

	if len(out.Errors) > 0 {
		return fmt.Errorf("GitLab GraphQL: %s", out.Errors[0].Message)
	}

	return json.Unmarshal(out.Data, v)
}

// Remote is where a checkout's origin lives: a host and the repository path on it
// (owner/name on GitHub, group/.../project on GitLab).
type Remote struct {
	Host string
	Path string
}

// GitHub reports whether the remote is github.com.
func (r Remote) GitHub() bool { return r.Host == "github.com" }

var (
	scpRemoteRe = regexp.MustCompile(`^[\w.-]+@([\w.-]+):(.+)$`)                   // git@host:group/project.git
	urlRemoteRe = regexp.MustCompile(`^\w+://(?:[^@/]+@)?([^/:]+)(?::\d+)?/(.+)$`) // https://host/group/project
)

// ParseRemote reads a git remote URL (https, ssh:// or scp-style).
func ParseRemote(url string) (Remote, bool) {
	url = strings.TrimSpace(url)

	m := scpRemoteRe.FindStringSubmatch(url)
	if m == nil {
		m = urlRemoteRe.FindStringSubmatch(url)
	}

	if m == nil {
		return Remote{}, false
	}

	path := strings.TrimSuffix(strings.TrimSuffix(m[2], "/"), ".git")
	host := strings.ToLower(m[1])

	if ValidRepoPath(host, path) != nil {
		return Remote{}, false
	}

	return Remote{Host: host, Path: path}, true
}

// repoSegmentRe is one path segment of a repository: the characters GitHub and GitLab names
// are made of, and nothing that could change a request URL.
var repoSegmentRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// ValidRepoPath checks a repository path that came from an origin remote or --repo before it
// is put into a URL that carries a token. GitHub (github.com) needs exactly owner/name;
// other hosts (GitLab) allow group/.../project, two or more segments. Each segment is limited
// to letters, digits, '.', '_' and '-', and may not be '.' or '..' or empty, so the path
// cannot hold '?', '#', '%', whitespace, control characters or backslashes.
func ValidRepoPath(host, path string) error {
	segments := strings.Split(path, "/")

	if host == "github.com" && len(segments) != 2 || len(segments) < 2 {
		return fmt.Errorf("repository path %q: want owner/name for GitHub, group/.../project for GitLab", path)
	}

	for _, s := range segments {
		if s == "." || s == ".." || !repoSegmentRe.MatchString(s) {
			return fmt.Errorf("repository path %q: segment %q may only hold letters, digits, '.', '_' and '-' and must not be empty, '.' or '..'", path, s)
		}
	}

	return nil
}

// githubRepoPath is a GitHub owner/name checked by ValidRepoPath and escaped per segment,
// ready to follow "/repos/" in a request URL.
func githubRepoPath(repo string) (string, error) {
	if err := ValidRepoPath("github.com", repo); err != nil {
		return "", err
	}

	segments := strings.Split(repo, "/")
	for i, s := range segments {
		segments[i] = neturl.PathEscape(s)
	}

	return strings.Join(segments, "/"), nil
}

// RemoteFromGit is a checkout's origin remote.
func RemoteFromGit(dir string) (Remote, error) {
	out, err := exec.Command("git", "-C", dir, "remote", "get-url", "origin").Output()
	if err != nil {
		return Remote{}, fmt.Errorf("no origin remote in %s - pass --repo", dir)
	}

	r, ok := ParseRemote(string(out))
	if !ok {
		return Remote{}, fmt.Errorf("can't read origin remote %q of %s (not an owner/name or group/.../project path of safe characters) - pass --repo", strings.TrimSpace(string(out)), dir)
	}

	return r, nil
}
