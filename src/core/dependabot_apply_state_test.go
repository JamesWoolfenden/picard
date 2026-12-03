package core

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

func TestApplyDecisionsNeverPatchesANonOpenAlert(t *testing.T) {
	var (
		mu       sync.Mutex
		requests []string
	)

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		requests = append(requests, r.Method+" "+r.URL.Path)
		mu.Unlock()

		_ = json.NewEncoder(w).Encode(map[string]any{"number": 1})
	}))
	t.Cleanup(server.Close)

	gh := &GitHub{BaseURL: server.URL, Token: "test-token", Client: server.Client()}

	open := Alert{Number: 1, State: "open"}
	dismissed := Alert{Number: 2, State: "dismissed"}
	fixed := Alert{Number: 3, State: "fixed"}

	decisions := []AlertDecision{
		{Alert: open, Action: ActionDismiss, DismissReason: "not_used"},
		{Alert: dismissed, Action: ActionDismiss, DismissReason: "not_used"},
		{Alert: fixed, Action: ActionDismiss, DismissReason: "not_used"},
	}

	if err := ApplyDecisions(gh, "o/r", decisions, true); err != nil {
		t.Fatal(err)
	}

	mu.Lock()
	defer mu.Unlock()

	if len(requests) != 1 || requests[0] != "PATCH /repos/o/r/dependabot/alerts/1" {
		t.Errorf("requests = %v, want only the PATCH of the open alert 1", requests)
	}

	for _, i := range []int{1, 2} {
		d := decisions[i]
		if d.Applied || d.Action != ActionSkip || !strings.Contains(d.Reason, d.Alert.State) {
			t.Errorf("alert %d (%s): applied=%v action=%q reason=%q, want skipped with the state named", d.Alert.Number, d.Alert.State, d.Applied, d.Action, d.Reason)
		}
	}

	if !decisions[0].Applied {
		t.Error("the open alert was not dismissed")
	}
}

func TestCheckApplyStateRefusesReplayedStates(t *testing.T) {
	refused := []struct {
		state        string
		apply, judge bool
		flag         string
	}{
		{"dismissed", true, false, "--apply"},
		{"fixed", true, false, "--apply"},
		{"dismissed", false, true, "--apply-judged"},
		{"fixed", true, true, "--apply"},
		{"auto_dismissed", true, false, "--apply"},
	}

	for _, c := range refused {
		err := CheckApplyState(c.state, c.apply, c.judge)
		if err == nil || !strings.Contains(err.Error(), c.flag) || !strings.Contains(err.Error(), c.state) {
			t.Errorf("CheckApplyState(%q, %v, %v) = %v, want an error naming %s and the state", c.state, c.apply, c.judge, err, c.flag)
		}
	}

	allowed := []struct {
		state        string
		apply, judge bool
	}{
		{"open", true, false},
		{"", true, true},
		{"open", false, true},
		{"fixed", false, false},
		{"dismissed", false, false},
	}

	for _, c := range allowed {
		if err := CheckApplyState(c.state, c.apply, c.judge); err != nil {
			t.Errorf("CheckApplyState(%q, %v, %v) = %v, want nil", c.state, c.apply, c.judge, err)
		}
	}
}
