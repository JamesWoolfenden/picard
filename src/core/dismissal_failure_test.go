package core

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// faultServer is a fake GitHub that answers every PATCH 200 except for the alert numbers
// listed in faults, which fail with "403", "500" or "drop" (the connection is closed with
// no response). It records the alert numbers PATCHed, in order.
type faultServer struct {
	mu       sync.Mutex
	patched  []int
	patchURL []string
}

func newFaultServer(t *testing.T, faults map[int]string) (*GitHub, *faultServer) {
	t.Helper()

	fs := &faultServer{}

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPatch {
			http.NotFound(w, r)

			return
		}

		number, err := strconv.Atoi(r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:])
		if err != nil {
			t.Errorf("unexpected path %s", r.URL.Path)
		}

		fs.mu.Lock()
		fs.patched = append(fs.patched, number)
		fs.patchURL = append(fs.patchURL, r.URL.Path)
		fs.mu.Unlock()

		switch faults[number] {
		case "403":
			w.WriteHeader(http.StatusForbidden)
			_, _ = w.Write([]byte(`{"message":"Resource not accessible by integration"}`))
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"message":"server exploded"}`))
		case "drop":
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				conn.Close()
			}
		default:
			_, _ = w.Write([]byte(`{}`))
		}
	}))
	t.Cleanup(server.Close)

	return &GitHub{BaseURL: server.URL, Token: "test-token", Client: server.Client()}, fs
}

func (fs *faultServer) requests() []int {
	fs.mu.Lock()
	defer fs.mu.Unlock()

	return append([]int(nil), fs.patched...)
}

// spec is one decision to apply, whichever kind of alert it is.
type spec struct {
	number int
	action string
	judged bool
	state  string // Dependabot alerts only
}

type outcome struct {
	number  int
	action  string
	applied bool
}

// applier runs the real ApplyDecisions or ApplyScorecard over the specs.
type applier struct {
	name  string
	path  string // the API path the PATCHes go to
	apply func(gh *GitHub, specs []spec, judged bool) ([]outcome, error)
}

var appliers = []applier{
	{
		name: "ApplyDecisions",
		path: "/repos/o/r/dependabot/alerts/",
		apply: func(gh *GitHub, specs []spec, judged bool) ([]outcome, error) {
			var decisions []AlertDecision

			for _, s := range specs {
				decisions = append(decisions, AlertDecision{
					Alert: Alert{Number: s.number, State: s.state}, Action: s.action, Judged: s.judged,
					DismissReason: "not_used", Reason: "r",
				})
			}

			err := ApplyDecisions(gh, "o/r", decisions, judged)

			var out []outcome
			for _, d := range decisions {
				out = append(out, outcome{d.Alert.Number, d.Action, d.Applied})
			}

			return out, err
		},
	},
	{
		name: "ApplyScorecard",
		path: "/repos/o/r/code-scanning/alerts/",
		apply: func(gh *GitHub, specs []spec, judged bool) ([]outcome, error) {
			plan := &ScorecardPlan{}

			for _, s := range specs {
				plan.Decisions = append(plan.Decisions, ScorecardDecision{
					Alert: CodeScanningAlert{Number: s.number}, Action: s.action, Judged: s.judged,
					DismissReason: "false positive", Reason: "r",
				})
			}

			err := ApplyScorecard(gh, "o/r", plan, judged)

			var out []outcome
			for _, d := range plan.Decisions {
				out = append(out, outcome{d.Alert.Number, d.Action, d.Applied})
			}

			return out, err
		},
	},
}

func dismissAll(numbers ...int) []spec {
	var specs []spec

	for _, n := range numbers {
		specs = append(specs, spec{number: n, action: ActionDismiss, state: "open"})
	}

	return specs
}

func intsEqual(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}

	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}

	return true
}

// A failing alert in the middle [ok, fail, ok]: the alert after it is still attempted, the
// failed one is left Applied=false and still Action dismiss (the code leaves the decision
// untouched on error), the others are Applied, and the error is the failure's.
func TestApplyDismissalsContinuePastAFailure(t *testing.T) {
	for _, a := range appliers {
		for _, fault := range []string{"403", "500", "drop"} {
			t.Run(a.name+"/"+fault, func(t *testing.T) {
				gh, fs := newFaultServer(t, map[int]string{2: fault})

				out, err := a.apply(gh, dismissAll(1, 2, 3), true)
				if err == nil {
					t.Fatal("error = nil, want the failure of alert 2 returned")
				}

				// (1) the loop continued: alert 3 was attempted after alert 2 failed.
				if got := fs.requests(); !intsEqual(got, []int{1, 2, 3}) {
					t.Errorf("PATCHed alerts = %v, want [1 2 3] (every alert attempted, each once)", got)
				}

				// (2) Applied only where the PATCH succeeded; the failed decision is untouched.
				want := []outcome{{1, ActionDismiss, true}, {2, ActionDismiss, false}, {3, ActionDismiss, true}}
				for i, w := range want {
					if out[i] != w {
						t.Errorf("decision %d = %+v, want %+v", i, out[i], w)
					}
				}

				// The error names the failing alert's URL.
				if !strings.Contains(err.Error(), a.path+"2") {
					t.Errorf("error %q does not name the failing alert URL ...%s2", err, a.path)
				}

				var he *HTTPError

				switch fault {
				case "drop":
					if errors.As(err, &he) {
						t.Errorf("a dropped connection came back as an HTTPError: %v", err)
					}
				default:
					want, _ := strconv.Atoi(fault)
					if !errors.As(err, &he) || he.Status != want {
						t.Errorf("error = %v, want an *HTTPError with status %d", err, want)
					}
				}
			})
		}
	}
}

// (3) With two failures the earlier alert's error is returned, not the last one.
func TestApplyDismissalsReturnTheFirstError(t *testing.T) {
	for _, a := range appliers {
		t.Run(a.name, func(t *testing.T) {
			gh, fs := newFaultServer(t, map[int]string{2: "403", 4: "500"})

			out, err := a.apply(gh, dismissAll(1, 2, 3, 4, 5), true)

			var he *HTTPError
			if !errors.As(err, &he) {
				t.Fatalf("error = %v, want an *HTTPError", err)
			}

			if he.Status != http.StatusForbidden || !strings.Contains(he.URL, a.path+"2") {
				t.Errorf("error = %v, want the first failure (403 on alert 2), not the later 500 on alert 4", err)
			}

			if got := fs.requests(); !intsEqual(got, []int{1, 2, 3, 4, 5}) {
				t.Errorf("PATCHed alerts = %v, want all five attempted", got)
			}

			wantApplied := []bool{true, false, true, false, true}
			for i, o := range out {
				if o.applied != wantApplied[i] || o.action != ActionDismiss {
					t.Errorf("decision %d = %+v, want applied=%v action=dismiss", i, o, wantApplied[i])
				}
			}
		})
	}
}

// (4) No failure: nil error and every decision applied.
func TestApplyDismissalsWithoutFailureReturnNil(t *testing.T) {
	for _, a := range appliers {
		t.Run(a.name, func(t *testing.T) {
			gh, fs := newFaultServer(t, nil)

			out, err := a.apply(gh, dismissAll(1, 2, 3), true)
			if err != nil {
				t.Fatalf("error = %v, want nil", err)
			}

			if got := fs.requests(); !intsEqual(got, []int{1, 2, 3}) {
				t.Errorf("PATCHed alerts = %v, want [1 2 3]", got)
			}

			for _, o := range out {
				if !o.applied {
					t.Errorf("decision %+v not applied", o)
				}
			}
		})
	}
}

// (5) A judged decision is not attempted unless judged is set, and non-dismiss decisions
// never send a request; those two are left unapplied and untouched.
func TestApplyDismissalsSendNothingForJudgedOrNonDismiss(t *testing.T) {
	specs := []spec{
		{number: 1, action: ActionDismiss, state: "open"},
		{number: 2, action: ActionDismiss, judged: true, state: "open"},
		{number: 3, action: ActionSkip, state: "open"},
		{number: 4, action: ActionKeepOpen, state: "open"},
	}

	for _, a := range appliers {
		t.Run(a.name+"/judged=false", func(t *testing.T) {
			gh, fs := newFaultServer(t, nil)

			out, err := a.apply(gh, specs, false)
			if err != nil {
				t.Fatal(err)
			}

			if got := fs.requests(); !intsEqual(got, []int{1}) {
				t.Errorf("PATCHed alerts = %v, want only [1]: judged alert 2 and the skip and keep-open decisions send nothing", got)
			}

			want := []outcome{{1, ActionDismiss, true}, {2, ActionDismiss, false}, {3, ActionSkip, false}, {4, ActionKeepOpen, false}}
			for i, w := range want {
				if out[i] != w {
					t.Errorf("decision %d = %+v, want %+v", i, out[i], w)
				}
			}
		})

		t.Run(a.name+"/judged=true", func(t *testing.T) {
			gh, fs := newFaultServer(t, nil)

			out, err := a.apply(gh, specs, true)
			if err != nil {
				t.Fatal(err)
			}

			if got := fs.requests(); !intsEqual(got, []int{1, 2}) {
				t.Errorf("PATCHed alerts = %v, want [1 2]: the judged alert is attempted, skip and keep-open still are not", got)
			}

			if !out[1].applied || out[2].applied || out[3].applied {
				t.Errorf("outcomes = %+v", out)
			}
		})
	}
}

// A failure on a judged alert behaves the same as on a fact alert, and a failing first or
// last alert is reported too (the error does not depend on position).
func TestApplyDismissalsFailureAtEitherEnd(t *testing.T) {
	for _, a := range appliers {
		for _, failing := range []int{1, 3} {
			t.Run(fmt.Sprintf("%s/fail%d", a.name, failing), func(t *testing.T) {
				gh, fs := newFaultServer(t, map[int]string{failing: "500"})

				out, err := a.apply(gh, dismissAll(1, 2, 3), true)

				var he *HTTPError
				if !errors.As(err, &he) || !strings.Contains(he.URL, fmt.Sprintf("%s%d", a.path, failing)) {
					t.Fatalf("error = %v, want an HTTPError for alert %d", err, failing)
				}

				if got := fs.requests(); !intsEqual(got, []int{1, 2, 3}) {
					t.Errorf("PATCHed alerts = %v, want all attempted", got)
				}

				for _, o := range out {
					if o.applied == (o.number == failing) {
						t.Errorf("decision %+v: applied should be false only for alert %d", o, failing)
					}
				}
			})
		}
	}
}
