package main

import (
	"bytes"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// buildPicard compiles the real binary into a temp dir so the tests see its exit status.
func buildPicard(t *testing.T) string {
	t.Helper()

	name := "picard"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}

	bin := filepath.Join(t.TempDir(), name)

	if out, err := exec.Command("go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}

	return bin
}

// An unrecognised target OS or architecture, from a flag or from picard.yaml, fails
// `picard surface` before any lock is read or request made: it would otherwise match no wheel
// and make every native package read as not shipped. Stdout stays empty.
func TestSurfaceRejectsUnrecognisedPlatformAndArch(t *testing.T) {
	bin := buildPicard(t)

	yamlDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(yamlDir, "picard.yaml"), []byte("platform: Beos\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		dir  string
		args []string
		want []string
	}{
		{"flag typo", t.TempDir(), []string{"--platform", "bogus"}, []string{"--platform", "linux, windows or macos"}},
		{"flag arch", t.TempDir(), []string{"--arch", "i386"}, []string{"--arch", "x86_64 or arm64"}},
		{"picard.yaml", yamlDir, nil, []string{"picard.yaml", "linux, windows or macos"}},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			args := append([]string{"surface", "-d", c.dir, "--no-history"}, c.args...)
			cmd := exec.Command(bin, args...)
			cmd.Stdout, cmd.Stderr = &stdout, &stderr

			err := cmd.Run()

			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() == 0 {
				t.Fatalf("exit = %v, want a non-zero exit status", err)
			}

			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}

			for _, w := range c.want {
				if !strings.Contains(stderr.String(), w) {
					t.Errorf("stderr = %q, want it to contain %q", stderr.String(), w)
				}
			}

			if strings.Contains(stderr.String(), "lock file") {
				t.Errorf("stderr = %q: the target was checked after the lock was looked for", stderr.String())
			}
		})
	}
}

// `picard surface` on a directory holding only a lock it does not read exits non-zero with
// the unsupported-lock error, not a missing-file or TOML parse error.
func TestSurfaceNamesTheUnsupportedLock(t *testing.T) {
	bin := buildPicard(t)

	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "yarn.lock"), []byte("# yarn lockfile v1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	for _, args := range [][]string{{}, {"--lock", filepath.Join(dir, "yarn.lock")}} {
		var stdout, stderr bytes.Buffer

		cmd := exec.Command(bin, append([]string{"surface", "-d", dir, "--no-history"}, args...)...)
		cmd.Stdout, cmd.Stderr = &stdout, &stderr

		var exit *exec.ExitError
		if err := cmd.Run(); !errors.As(err, &exit) || exit.ExitCode() == 0 {
			t.Fatalf("args %v: exit = %v, want a non-zero exit status", args, err)
		}

		if !strings.Contains(stderr.String(), "surface supports uv.lock, package-lock.json and go.mod") || !strings.Contains(stderr.String(), "yarn.lock") {
			t.Errorf("args %v: stderr = %q, want the unsupported-lock error naming yarn.lock", args, stderr.String())
		}
	}
}

// A --repo value that is not owner/name (or a remote URL) is refused naming the accepted
// form, before any request: it would otherwise be placed in GitHub API URLs that carry the
// token. The proxy points at a closed port, so a request would fail with a connection error.
func TestDependabotRefusesHostileRepoBeforeAnyRequest(t *testing.T) {
	bin := buildPicard(t)

	for _, repo := range []string{
		"owner/name/../../orgs/x",
		"owner/name?per_page=1",
		"owner/name#frag",
		"owner/%2e%2e/x",
		"owner/a b",
		"onlyone",
		"a/b/c",
	} {
		var stdout, stderr bytes.Buffer

		cmd := exec.Command(bin, "dependabot", "-d", t.TempDir(), "--repo", repo)
		cmd.Env = append(os.Environ(), "GITHUB_TOKEN=not-a-real-token", "HTTPS_PROXY=http://127.0.0.1:1", "HTTP_PROXY=http://127.0.0.1:1")
		cmd.Stdout, cmd.Stderr = &stdout, &stderr

		err := cmd.Run()

		var exit *exec.ExitError
		if !errors.As(err, &exit) || exit.ExitCode() == 0 {
			t.Fatalf("--repo %q: exit = %v, want a non-zero exit status", repo, err)
		}

		if !strings.Contains(stderr.String(), "--repo") || !strings.Contains(stderr.String(), "owner/name") {
			t.Errorf("--repo %q: stderr = %q, want a refusal naming --repo and owner/name", repo, stderr.String())
		}
	}
}

// checkFormat accepts only the listed values and keeps the per-command wording.
func TestCheckFormat(t *testing.T) {
	if err := checkFormat("json", "table", "json"); err != nil {
		t.Errorf("json: %v", err)
	}

	err := checkFormat("yaml", "table", "json")
	if err == nil || err.Error() != `unknown format "yaml" (table or json)` {
		t.Errorf("yaml: err = %v, want the unknown-format error", err)
	}
}

// A bad --format is refused before any request, so --apply never dismisses alerts and then
// fails on the typo. The proxy points at a closed port: a request would surface as a network
// error instead of the format error.
func TestDependabotRejectsBadFormatBeforeAnyRequest(t *testing.T) {
	bin := buildPicard(t)

	for _, flags := range [][]string{{"--apply"}, {"--apply-judged"}, {}} {
		t.Run(strings.Join(flags, "")+"dry", func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			args := append([]string{"dependabot", "-d", t.TempDir(), "--repo", "owner/name", "--format", "bogus"}, flags...)
			cmd := exec.Command(bin, args...)
			cmd.Env = append(os.Environ(), "GITHUB_TOKEN=not-a-real-token",
				"HTTPS_PROXY=http://127.0.0.1:1", "HTTP_PROXY=http://127.0.0.1:1", "ALL_PROXY=http://127.0.0.1:1")
			cmd.Stdout, cmd.Stderr = &stdout, &stderr

			err := cmd.Run()

			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() == 0 {
				t.Fatalf("exit = %v, want a non-zero exit status", err)
			}

			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}

			// The logger escapes the quotes, so match the pieces.
			if got := stderr.String(); !strings.Contains(got, "unknown format") || !strings.Contains(got, "bogus") || !strings.Contains(got, "(table or json)") {
				t.Errorf("stderr = %q, want the unknown-format error naming bogus and table or json", stderr.String())
			}

			for _, bad := range []string{"127.0.0.1", "proxy", "dial", "connect"} {
				if strings.Contains(stderr.String(), bad) {
					t.Errorf("stderr = %q mentions %q: a request was attempted before the format was checked", stderr.String(), bad)
				}
			}
		})
	}
}

// runDependabot runs the real binary with a closed proxy and fake tokens, so anything that
// reaches the network fails with proxy text instead of succeeding.
func runDependabot(t *testing.T, bin string, args ...string) (string, int) {
	t.Helper()

	var stdout, stderr bytes.Buffer

	cmd := exec.Command(bin, append([]string{"dependabot", "-d", t.TempDir()}, args...)...)
	cmd.Env = append(os.Environ(), "GITLAB_TOKEN=not-a-real-token", "GITHUB_TOKEN=not-a-real-token",
		"HTTPS_PROXY=http://127.0.0.1:1", "HTTP_PROXY=http://127.0.0.1:1", "ALL_PROXY=http://127.0.0.1:1")
	cmd.Stdout, cmd.Stderr = &stdout, &stderr

	code := 0

	if err := cmd.Run(); err != nil {
		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("run: %v", err)
		}

		code = exit.ExitCode()
	}

	return stderr.String(), code
}

// On a GitLab project --state has no meaning: a non-open value is refused before any token
// lookup or request, while the default or an explicit open is not.
func TestDependabotGitLabRefusesState(t *testing.T) {
	bin := buildPicard(t)

	got, code := runDependabot(t, bin, "--repo", "https://gitlab.com/g/p", "--state", "fixed")
	if code == 0 {
		t.Fatalf("exit = 0, want a non-zero exit status")
	}

	if !strings.Contains(got, "--state fixed") || !strings.Contains(got, "GitLab") {
		t.Errorf("stderr = %q, want an error naming --state and GitLab", got)
	}

	for _, bad := range []string{"127.0.0.1", "proxy", "dial", "connect"} {
		if strings.Contains(got, bad) {
			t.Errorf("stderr = %q mentions %q: a request was attempted before --state was checked", got, bad)
		}
	}

	got, _ = runDependabot(t, bin, "--repo", "https://gitlab.com/g/p", "--state", "open")
	if strings.Contains(got, "no meaning") {
		t.Errorf("--state open was refused: %q", got)
	}
}

// Flags that do nothing on GitLab are warned about, once, naming only those that were set.
func TestDependabotGitLabWarnsIgnoredFlags(t *testing.T) {
	bin := buildPicard(t)

	got, _ := runDependabot(t, bin, "--repo", "https://gitlab.com/g/p", "--coverage", "x", "--assess")
	if !strings.Contains(got, "--coverage") || !strings.Contains(got, "--assess") || !strings.Contains(got, "ignored") {
		t.Errorf("stderr = %q, want a warning naming --coverage and --assess", got)
	}

	if strings.Contains(got, "--deployment") {
		t.Errorf("stderr = %q names --deployment, which was not set", got)
	}

	if !strings.Contains(got, "127.0.0.1") && !strings.Contains(got, "proxy") {
		t.Errorf("stderr = %q, want the run to carry on to the network", got)
	}

	got, _ = runDependabot(t, bin, "--repo", "https://gitlab.com/g/p")
	if strings.Contains(got, "ignored") {
		t.Errorf("default flags warned: %q", got)
	}

	got, _ = runDependabot(t, bin, "--repo", "owner/name", "--state", "fixed", "--coverage", "x", "--assess")
	if strings.Contains(got, "ignored") || strings.Contains(got, "no meaning") {
		t.Errorf("a GitHub repo got a GitLab message: %q", got)
	}
}

// A directory with no lock file is an error, not a clean scan:the GitHub Action loops over
// directories and a mistyped one must not pass the gate. Stdout stays empty for every
// format, so nothing downstream reads "no findings" into it.
func TestScanWithNoLockFileExitsNonZero(t *testing.T) {
	bin := buildPicard(t)

	for _, format := range []string{"table", "json", "vex"} {
		t.Run(format, func(t *testing.T) {
			var stdout, stderr bytes.Buffer

			cmd := exec.Command(bin, "scan", "-d", t.TempDir(), "--format", format, "--no-exploit-intel")
			cmd.Stdout, cmd.Stderr = &stdout, &stderr

			err := cmd.Run()

			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.ExitCode() == 0 {
				t.Fatalf("exit = %v, want a non-zero exit status", err)
			}

			if stdout.Len() != 0 {
				t.Errorf("stdout = %q, want empty", stdout.String())
			}

			if !strings.Contains(stderr.String(), "has no lock file picard reads") || !strings.Contains(stderr.String(), "nothing to scan") {
				t.Errorf("stderr = %q, want the no-lock-file message", stderr.String())
			}
		})
	}
}
