package core

import (
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// The tests below stand in for the go command with this test binary: goCommand points at it
// and GO_HELPER_MODE says what the stub does. TestMain runs the stub before any test flag is
// parsed, because go list's arguments ("list -mod=readonly ...") are not test flags.
func TestMain(m *testing.M) {
	switch os.Getenv("GO_HELPER_MODE") {
	case "":
		os.Exit(m.Run())
	case "hang":
		// Like go downloading a toolchain: a child that inherits stdout/stderr and outlives
		// the parent being killed, while the parent hangs too.
		child := exec.Command(os.Args[0])
		child.Env = append(os.Environ(), "GO_HELPER_MODE=sleep")
		child.Dir = os.TempDir() // not the scanned dir, which the test removes
		child.Stdout, child.Stderr = os.Stdout, os.Stderr

		if err := child.Start(); err != nil {
			os.Exit(3)
		}

		time.Sleep(time.Minute)
	case "sleep":
		time.Sleep(6 * time.Second)
	case "fail":
		fmt.Fprint(os.Stderr, os.Getenv("GO_HELPER_STDERR"))
		os.Exit(1)
	}

	os.Exit(0)
}

func useGoStub(t *testing.T, mode string) {
	t.Helper()

	t.Setenv("GO_HELPER_MODE", mode)

	oldCmd, oldTimeout, oldDelay := goCommand, goListTimeout, goListWaitDelay
	goCommand, goListTimeout, goListWaitDelay = os.Args[0], 500*time.Millisecond, 200*time.Millisecond

	t.Cleanup(func() { goCommand, goListTimeout, goListWaitDelay = oldCmd, oldTimeout, oldDelay })
}

// A go list that never returns must not stall the scan: the call comes back after the
// deadline - even though a grandchild still holds the output pipes open - with an error that
// says it timed out and for which platform.
func TestGoListTimesOutEvenWhenAChildHoldsThePipes(t *testing.T) {
	calls := map[string]func(string) error{
		"goListDeps":    func(d string) error { _, _, err := goListDeps(d); return err },
		"goModuleEdges": func(d string) error { _, err := goModuleEdges(d); return err },
	}

	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			useGoStub(t, "hang")

			start := time.Now()
			err := call(t.TempDir())
			took := time.Since(start)

			if took > 3*time.Second {
				t.Errorf("returned after %s, want it bounded by the %s timeout", took, goListTimeout)
			}

			if err == nil {
				t.Fatal("a go list that hung returned no error")
			}

			if !strings.Contains(err.Error(), "timed out") {
				t.Errorf("error %q does not say the run timed out", err)
			}

			if !strings.Contains(err.Error(), "linux/amd64") {
				t.Errorf("error %q does not name the platform", err)
			}
		})
	}
}

// The reason go list failed is on stderr, not in "exit status 1": it must reach the error,
// scrubbed (the checkout can put anything in it) and capped.
func TestGoListFailureCarriesScrubbedCappedStderr(t *testing.T) {
	t.Run("message reaches the error", func(t *testing.T) {
		useGoStub(t, "fail")
		t.Setenv("GO_HELPER_STDERR", "go: updates to go.sum needed\n")

		_, _, err := goListDeps(t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "updates to go.sum needed") {
			t.Errorf("goListDeps error = %v, want go's stderr in it", err)
		}

		_, err = goModuleEdges(t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "updates to go.sum needed") {
			t.Errorf("goModuleEdges error = %v, want go's stderr in it", err)
		}
	})

	t.Run("control characters are scrubbed", func(t *testing.T) {
		useGoStub(t, "fail")
		t.Setenv("GO_HELPER_STDERR", "bad module\n::error::pwned\x1b[31m red\r\n")

		_, _, err := goListDeps(t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "bad module") {
			t.Fatalf("error = %v, want go's stderr in it", err)
		}

		for _, r := range err.Error() {
			if r < 0x20 || r == 0x7f {
				t.Errorf("error %q holds control character %q", err, r)

				break
			}
		}
	})

	t.Run("long stderr is truncated", func(t *testing.T) {
		useGoStub(t, "fail")
		t.Setenv("GO_HELPER_STDERR", strings.Repeat("x", 5000))

		_, _, err := goListDeps(t.TempDir())
		if err == nil || !strings.Contains(err.Error(), "xxx") {
			t.Fatalf("error = %v, want go's stderr in it", err)
		}

		if n := len(err.Error()); n > 1000 {
			t.Errorf("error is %d bytes, want the stderr capped to a few hundred", n)
		}
	})
}
