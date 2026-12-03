package core

import (
	"context"
	"errors"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeGovulncheck replaces govulncheckScan and the timeout for one test. hang decides, from
// the run's environment, whether the run blocks for ever (ignoring ctx, like a stage of the
// in-process scan that never polls it); everything else prints a package-level finding, or
// fails with failErr when set. calls counts runs by "GOOS/GOARCH/cgo".
func fakeGovulncheck(t *testing.T, timeout time.Duration, hang func(env []string) bool, failErr error) *map[string]int {
	t.Helper()

	oldScan, oldTimeout := govulncheckScan, govulncheckTimeout
	release := make(chan struct{})

	t.Cleanup(func() {
		close(release)

		govulncheckScan, govulncheckTimeout = oldScan, oldTimeout
	})

	var mu sync.Mutex

	calls := map[string]int{}

	govulncheckScan = func(_ context.Context, env []string, _ string, out, _ io.Writer) error {
		key := envValue(env, "GOOS") + "/" + envValue(env, "GOARCH") + "/" + envValue(env, "CGO_ENABLED")

		mu.Lock()
		calls[key]++
		mu.Unlock()

		if hang(env) {
			<-release

			return nil
		}

		if failErr != nil && envValue(env, "CGO_ENABLED") == "1" {
			return failErr
		}

		_, err := io.WriteString(out, `{"finding": {"osv": "GO-1", "trace": [{"module": "m", "package": "m/p"}]}}`)

		return err
	}
	govulncheckTimeout = timeout

	return &calls
}

// envValue is the last value set for key, as exec treats a repeated variable.
func envValue(env []string, key string) string {
	v := ""

	for _, e := range env {
		if rest, ok := strings.CutPrefix(e, key+"="); ok {
			v = rest
		}
	}

	return v
}

// A run that never ends - and ignores its context - must come back as a timeout error soon
// after the limit, saying how long the limit was.
func TestRunGovulncheckTimesOutAHungRun(t *testing.T) {
	fakeGovulncheck(t, 100*time.Millisecond, func([]string) bool { return true }, nil)

	type outcome struct {
		reach map[string]*GoReach
		err   error
	}

	ch := make(chan outcome, 1)
	dir := t.TempDir()
	start := time.Now()

	go func() {
		reach, err := runGovulncheck(dir,"", "linux", "amd64", "1", "linux/amd64")
		ch <- outcome{reach, err}
	}()

	var got outcome

	select {
	case got = <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("hung run still blocked 2s after a 100ms limit: no timeout")
	}

	elapsed, err := time.Since(start), got.err

	if !errors.Is(err, errGovulncheckTimeout) {
		t.Fatalf("hung run: want a timeout error, got reach=%v err=%v", got.reach, err)
	}

	if !strings.Contains(err.Error(), "100ms") {
		t.Errorf("timeout error should say after how long: %v", err)
	}

	if elapsed > 600*time.Millisecond {
		t.Errorf("hung run returned after %s, want within ~100ms of the 100ms limit", elapsed)
	}
}

// A timeout on a cgo=1 run is not a cgo problem: no cgo=0 retry (which would double the wait),
// and the platform is reported unloaded - the same verdict-weakening path as any failed run.
func TestGoVulnCheckDoesNotRetryATimedOutCgoRun(t *testing.T) {
	calls := fakeGovulncheck(t, 100*time.Millisecond, func(env []string) bool { return envValue(env, "CGO_ENABLED") == "1" }, nil)

	got, err := goVulnCheck(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}

	for _, key := range []string{"linux/arm64/0", "darwin/arm64/0", "windows/amd64/0"} {
		if n := (*calls)[key]; n != 0 {
			t.Errorf("%s ran %d times after a cgo=1 timeout, want no retry", key, n)
		}
	}

	if n := (*calls)["linux/amd64/1"]; n != 1 {
		t.Errorf("linux/amd64/1 ran %d times, want 1", n)
	}

	r := got["GO-1"]
	if r == nil || r.Level != GoReachImported {
		t.Fatalf("want GO-1 imported from the cgo=0 platform, got %+v", r)
	}

	if r.Fact() || len(r.Unloaded) != 4 || len(r.WithoutCgo) != 0 {
		t.Errorf("timed-out platforms must be Unloaded (4, not a Fact, none WithoutCgo): %+v", r)
	}
}

// A real, non-timeout failure on a cgo=1 run still falls back to cgo=0.
func TestGoVulnCheckStillRetriesACgoFailureWithoutCgo(t *testing.T) {
	calls := fakeGovulncheck(t, time.Minute, func([]string) bool { return false }, errors.New("no C compiler"))

	got, err := goVulnCheck(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}

	for _, key := range []string{"linux/arm64/0", "darwin/arm64/0", "windows/amd64/0"} {
		if n := (*calls)[key]; n != 1 {
			t.Errorf("%s ran %d times, want 1 retry", key, n)
		}
	}

	r := got["GO-1"]
	if r == nil || len(r.Unloaded) != 0 || !slices.Equal(r.WithoutCgo, []string{"linux/amd64", "linux/arm64", "darwin/arm64", "windows/amd64"}) {
		t.Errorf("want all four cgo platforms WithoutCgo, none Unloaded: %+v", r)
	}
}
