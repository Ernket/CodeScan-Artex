package agent

import "testing"

// TestWrapupDisabledTools covers the policy introduced when the worker's wrap-up
// list was still []string{"Bash"} — a tool that does not exist on the code-audit
// tool surface, i.e. the list disabled nothing and the final turns kept being spent
// on fresh reading instead of write-back.
func TestWrapupDisabledTools(t *testing.T) {
	has := func(list []string, name string) bool {
		for _, v := range list {
			if v == name {
				return true
			}
		}
		return false
	}

	worker := WrapupDisabledTools("worker")
	for _, want := range []string{"Read", "Grep", "Glob", "LS", "TodoWrite"} {
		if !has(worker, want) {
			t.Errorf("worker wrap-up should hide %q, got %v", want, worker)
		}
	}

	// The whole point of wrap-up is writing back — the write tools must stay.
	for _, keep := range []string{"record_fact", "report_finding", "insert_assets"} {
		if has(worker, keep) {
			t.Errorf("worker wrap-up must NOT hide write-back tool %q", keep)
		}
	}

	planner := WrapupDisabledTools("planner")
	for _, want := range []string{"Read", "Grep", "Glob", "LS"} {
		if !has(planner, want) {
			t.Errorf("planner wrap-up should hide %q, got %v", want, planner)
		}
	}
	// planner's todo store is per-task persistent and its wrap-up prompt asks it to
	// record the serial chain there, so TodoWrite must survive for planner.
	if has(planner, "TodoWrite") {
		t.Errorf("planner wrap-up must keep TodoWrite, got %v", planner)
	}
	for _, keep := range []string{"add_intent", "prove_goal"} {
		if has(planner, keep) {
			t.Errorf("planner wrap-up must NOT hide %q", keep)
		}
	}

	// mainagent's default wrap-up prompt says "do not start new exploration", so it
	// hides the readers too — but it never hides TodoWrite (not a persistent store).
	if main := WrapupDisabledTools("mainagent"); has(main, "TodoWrite") || !has(main, "Read") {
		t.Errorf("mainagent policy unexpected: %v", main)
	}

	// Unknown agents (chat, custom) keep their previous behaviour: nothing hidden.
	if got := WrapupDisabledTools("chat"); got != nil {
		t.Errorf("chat should keep the old behaviour, got %v", got)
	}
	if got := WrapupDisabledTools("some_custom_agent"); got != nil {
		t.Errorf("custom agent should keep the old behaviour, got %v", got)
	}
}

// TestWrapupDisabledToolsReturnsCopy makes sure a caller can't edit the policy in
// place (the slice is handed to the SDK for every run).
func TestWrapupDisabledToolsReturnsCopy(t *testing.T) {
	first := WrapupDisabledTools("worker")
	if len(first) == 0 {
		t.Fatal("worker policy is empty")
	}
	first[0] = "MUTATED"
	if WrapupDisabledTools("worker")[0] == "MUTATED" {
		t.Fatal("WrapupDisabledTools leaked its backing array")
	}
}
