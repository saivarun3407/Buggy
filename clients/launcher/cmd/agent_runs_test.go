package cmd

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/saivarun3407/buggy/clients/launcher/internal/compose"
	"github.com/saivarun3407/buggy/clients/launcher/internal/runtime"
	"github.com/spf13/cobra"
)

// stageRecorder holds what a faked agent stage did.
type stageRecorder struct {
	runs     []claudeRun
	records  []agentRunRecord
	statuses int
}

// fakeStage replaces the seams of the agent stage. The bridge's status answers
// with statuses in order (the last one repeats); Claude Code succeeds with no
// output unless the test sets runClaudeFn itself.
func fakeStage(t *testing.T, statuses []stageStatus) *stageRecorder {
	t.Helper()
	prevRun, prevFinal, prevStatus := runClaudeFn, finalizeHuntFn, bridgeStatusFn
	t.Cleanup(func() { runClaudeFn, finalizeHuntFn, bridgeStatusFn = prevRun, prevFinal, prevStatus })
	rec := &stageRecorder{}
	bridgeStatusFn = func(_ *compose.Compose, _, _, _ string, record []byte) (stageStatus, error) {
		if len(record) > 0 {
			var r agentRunRecord
			if err := json.Unmarshal(record, &r); err != nil {
				t.Fatalf("the record is not JSON: %s", record)
			}
			rec.records = append(rec.records, r)
		}
		i := min(rec.statuses, len(statuses)-1)
		rec.statuses++
		return statuses[i], nil
	}
	runClaudeFn = func(_ *compose.Compose, _ string, run claudeRun, _ string) (claudeResult, error) {
		rec.runs = append(rec.runs, run)
		return claudeResult{}, nil
	}
	finalizeHuntFn = func(*compose.Compose, string, string, agentStageOptions, string) error { return nil }
	return rec
}

func TestNextAttempt(t *testing.T) {
	open := stageStatus{BudgetTotal: 300, CallsUsed: 100, CallsLeft: 200, OpenLeads: 5}
	cases := []struct {
		name      string
		st        stageStatus
		statusErr error
		runErr    error
		done      int
		want      int
		why       string
	}{
		{name: "leads open and calls left", st: open, done: 1, want: 100},
		{name: "last attempt gets the rest", st: open, done: 2, want: 200},
		{name: "all attempts used", st: open, done: 3, why: "all 3 attempts"},
		{name: "nothing left open and nothing new", st: stageStatus{CallsLeft: 200}, done: 1, why: "no lead is left open"},
		{name: "queue empty, new captures", st: stageStatus{CallsLeft: 200, Progress: runProgress{NewCaptures: 9}}, done: 1, want: 100},
		{name: "queue empty, a finding filed", st: stageStatus{CallsLeft: 200, Progress: runProgress{Submitted: 1}}, done: 2, want: 200},
		{name: "queue empty, progress, budget spent", st: stageStatus{CallsLeft: 20, Progress: runProgress{NewCaptures: 9}}, done: 1, why: "budget is spent"},
		{name: "queue empty, progress, attempts used", st: stageStatus{CallsLeft: 200, Progress: runProgress{NewCaptures: 9}}, done: 3, why: "all 3 attempts"},
		{name: "queue empty, progress, halted", st: stageStatus{Halted: true, CallsLeft: 200, Progress: runProgress{NewCaptures: 9}}, done: 1, why: "halted"},
		{name: "queue empty, progress, claude failed", st: stageStatus{CallsLeft: 200, Progress: runProgress{NewCaptures: 9}}, runErr: errors.New("exit 1"), done: 1, why: "did not finish"},
		{name: "queue empty, progress, leads unknown", st: stageStatus{CallsLeft: 200, Errors: []string{"capture down"}, Progress: runProgress{NewCaptures: 9}}, done: 1, why: "could not be listed"},
		{name: "leads unknown", st: stageStatus{CallsLeft: 200, Errors: []string{"capture down"}}, done: 1, why: "could not be listed"},
		{name: "budget spent", st: stageStatus{CallsLeft: 20, OpenLeads: 3}, done: 1, why: "budget is spent"},
		{name: "halted", st: stageStatus{Halted: true, CallsLeft: 200, OpenLeads: 3}, done: 1, why: "halted"},
		{name: "claude failed", st: open, runErr: errors.New("exit 1"), done: 1, why: "did not finish"},
		{name: "status failed", st: open, statusErr: errors.New("no docker"), done: 1, why: "could not be read"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			share, why := nextAttempt(tc.st, tc.statusErr, tc.runErr, tc.done, 3)
			if share != tc.want || (tc.why != "" && !strings.Contains(why, tc.why)) || (tc.want > 0 && why != "") {
				t.Errorf("got (%d, %q), want (%d, ...%q)", share, why, tc.want, tc.why)
			}
		})
	}
}

func TestShares(t *testing.T) {
	if got := attemptShare(300, 3); got != 100 {
		t.Errorf("attemptShare(300, 3) = %d", got)
	}
	if attemptShare(10, 0) != 0 || attemptShare(0, 3) != 0 {
		t.Error("no attempts or no calls must give no share")
	}
	for n, want := range map[int]int{0: skepticMinCalls, 1: skepticMinCalls, 5: 50, 100: skepticMaxCalls} {
		if got := skepticShare(n); got != want {
			t.Errorf("skepticShare(%d) = %d, want %d", n, got, want)
		}
	}
}

func TestAgentSessions_KeepGoingWhileLeadsAreOpenThenDisprove(t *testing.T) {
	stackHome(t)
	rec := fakeStage(t, []stageStatus{
		{BudgetTotal: 300, CallsLeft: 300, OpenLeads: 6},                                                      // before
		{BudgetTotal: 300, CallsUsed: 100, CallsLeft: 200, OpenLeads: 3, Runs: []runCounts{{Calls: 100}}},     // after 1
		{BudgetTotal: 300, CallsUsed: 150, CallsLeft: 150, OpenLeads: 0, ToChallenge: 2},                      // after 2
		{BudgetTotal: 300, CallsUsed: 150, CallsLeft: 150, OpenLeads: 0, ToChallenge: 2, Runs: []runCounts{}}, // after skeptic
	})
	got := runAgentSessions(huntCompose(false), "acme", agentStageOptions{Web: true, Attempts: 3})
	if got != "ran" {
		t.Errorf("disprover = %q", got)
	}
	if len(rec.runs) != 3 {
		t.Fatalf("want two attempts and a disprover, got %+v", rec.runs)
	}
	first, second, skeptic := rec.runs[0], rec.runs[1], rec.runs[2]
	if first.Attempt != 1 || first.Share != 100 || second.Attempt != 2 || second.Share != 100 {
		t.Errorf("attempts and shares: %+v %+v", first, second)
	}
	if first.Session == "" || first.Session != second.Session || first.RunID == second.RunID {
		t.Errorf("attempts share a session and have their own run ids: %+v %+v", first, second)
	}
	if skeptic.Role != roleSkeptic || skeptic.Share != skepticShare(2) || skeptic.Web {
		t.Errorf("disprover run: %+v", skeptic)
	}
	if len(rec.records) != 3 || rec.records[2].Role != roleSkeptic || rec.records[0].Engagement != "acme" {
		t.Errorf("every session is recorded: %+v", rec.records)
	}
}

func TestAgentSessions_HaltedEngagementRunsNothing(t *testing.T) {
	stackHome(t)
	rec := fakeStage(t, []stageStatus{{Halted: true, HaltReason: "stop", CallsLeft: 300, OpenLeads: 4}})
	if got := runAgentSessions(huntCompose(false), "acme", agentStageOptions{Attempts: 3}); got != "skipped" {
		t.Errorf("disprover = %q", got)
	}
	if len(rec.runs) != 0 {
		t.Errorf("a halted engagement started Claude Code: %+v", rec.runs)
	}
}

func TestAgentSessions_HaltDuringAnAttemptStopsTheRest(t *testing.T) {
	stackHome(t)
	rec := fakeStage(t, []stageStatus{
		{CallsLeft: 300, OpenLeads: 6},
		{Halted: true, CallsLeft: 250, OpenLeads: 6, ToChallenge: 3},
	})
	if got := runAgentSessions(huntCompose(false), "acme", agentStageOptions{Attempts: 3}); got != "skipped" {
		t.Errorf("disprover = %q", got)
	}
	if len(rec.runs) != 1 {
		t.Errorf("runs after a halt: %+v", rec.runs)
	}
}

func TestAgentSessions_NoAgentFindingsNoDisprover(t *testing.T) {
	stackHome(t)
	rec := fakeStage(t, []stageStatus{{CallsLeft: 300, OpenLeads: 2}, {CallsLeft: 250, OpenLeads: 0}})
	if got := runAgentSessions(huntCompose(false), "acme", agentStageOptions{Attempts: 3}); got != "nothing" {
		t.Errorf("disprover = %q", got)
	}
	if len(rec.runs) != 1 || rec.runs[0].Role != roleAgent {
		t.Errorf("runs: %+v", rec.runs)
	}
}

// A hardened target: recon queued nothing, so the whole stage is the hunt
// beyond the queue. It goes on while each attempt turns something up and ends
// at the first attempt that does not.
func TestAgentSessions_AnEmptyQueueDoesNotEndTheStageWhileTheHuntMakesProgress(t *testing.T) {
	stackHome(t)
	rec := fakeStage(t, []stageStatus{
		{BudgetTotal: 300, CallsLeft: 300}, // before: no lead
		{BudgetTotal: 300, CallsUsed: 100, CallsLeft: 200, Progress: runProgress{NewCaptures: 40}},      // after 1
		{BudgetTotal: 300, CallsUsed: 130, CallsLeft: 170, Progress: runProgress{}},                     // after 2: nothing new
		{BudgetTotal: 300, CallsUsed: 130, CallsLeft: 170, Progress: runProgress{NewCaptures: 1 << 10}}, // never asked for
	})
	if got := runAgentSessions(huntCompose(false), "acme", agentStageOptions{Attempts: 3}); got != "nothing" {
		t.Errorf("disprover = %q", got)
	}
	if len(rec.runs) != 2 || rec.runs[1].Attempt != 2 || rec.runs[1].Share != 100 {
		t.Fatalf("want attempt 2 with 100 calls and no attempt 3, got %+v", rec.runs)
	}
}

func TestAgentSessions_AnEmptyQueueHuntUsesTheWholeBudgetOverTheAttempts(t *testing.T) {
	stackHome(t)
	going := runProgress{NewCaptures: 30, Submitted: 1}
	rec := fakeStage(t, []stageStatus{
		{BudgetTotal: 300, CallsLeft: 300},
		{BudgetTotal: 300, CallsUsed: 100, CallsLeft: 200, Progress: going},
		{BudgetTotal: 300, CallsUsed: 200, CallsLeft: 100, Progress: going},
		{BudgetTotal: 300, CallsUsed: 300, CallsLeft: 0, Progress: going},
	})
	runAgentSessions(huntCompose(false), "acme", agentStageOptions{Attempts: 3})
	shares := []int{}
	for _, run := range rec.runs {
		shares = append(shares, run.Share)
	}
	if !slices.Equal(shares, []int{100, 100, 100}) {
		t.Errorf("want three attempts of 100 calls, got %v", shares)
	}
}

// Without the attempts cap the loop still ends: a progressing hunt stops when
// what is left is too small for a session.
func TestAgentSessions_AProgressingHuntEndsWhenTheBudgetIsSpent(t *testing.T) {
	stackHome(t)
	going := runProgress{NewCaptures: 5}
	rec := fakeStage(t, []stageStatus{
		{BudgetTotal: 60, CallsLeft: 60},
		{BudgetTotal: 60, CallsUsed: 50, CallsLeft: 10, Progress: going},
	})
	runAgentSessions(huntCompose(false), "acme", agentStageOptions{Attempts: 50})
	if len(rec.runs) != 1 {
		t.Errorf("an attempt started on a spent budget: %+v", rec.runs)
	}
}

func TestAttemptLine_SaysWhyALaterAttemptStarts(t *testing.T) {
	open := attemptLine(2, 3, 100, stageStatus{OpenLeads: 4, CallsLeft: 200})
	if !strings.Contains(open, "4 lead(s) still open") || !strings.Contains(open, "gets 100") {
		t.Errorf("open leads: %q", open)
	}
	empty := attemptLine(2, 3, 100, stageStatus{CallsLeft: 200, Progress: runProgress{NewCaptures: 7, Submitted: 2}})
	if !strings.Contains(empty, "queue is empty") || !strings.Contains(empty, "7 new capture(s), 2 finding(s) filed") {
		t.Errorf("empty queue: %q", empty)
	}
}

func TestParseStatus_ReadsTheRunsProgressAndAnOlderBridgeReadsAsNone(t *testing.T) {
	st, err := parseStatus([]byte(`{"calls_left": 200, "open_leads": 0, "progress": {"run": "r1", "new_captures": 3, "submitted": 1}}`))
	if err != nil || st.Progress.NewCaptures != 3 || st.Progress.Submitted != 1 || !st.Progress.any() {
		t.Errorf("got %+v, %v", st.Progress, err)
	}
	old, err := parseStatus([]byte(`{"calls_left": 200, "open_leads": 0}`))
	if err != nil || old.Progress.any() {
		t.Errorf("a status without progress must read as none: %+v, %v", old.Progress, err)
	}
	if share, why := nextAttempt(old, nil, nil, 1, 3); share != 0 || !strings.Contains(why, "no lead is left open") {
		t.Errorf("an older bridge keeps the old stop: (%d, %q)", share, why)
	}
}

func TestStatusRun_PrefersTheRecordedLine(t *testing.T) {
	st := stageStatus{
		Runs:     []runCounts{{Run: "r1", Calls: 3}},
		Recorded: &runCounts{Run: "r1", ToolCalls: 7, SigninCalls: 2},
	}
	if got := st.run("r1"); got.Calls != 7 || got.SigninCalls != 2 {
		t.Errorf("got %+v", got)
	}
	if got := (stageStatus{Runs: st.Runs}).run("r1"); got.Calls != 3 {
		t.Errorf("got %+v", got)
	}
}

func TestBridgeRunArgs_MountsTheRecordsOnlyWhenThereAreSome(t *testing.T) {
	stackHome(t)
	c := dockerShaped(huntCompose(false))
	with := bridgeRunArgs(c, nil, "/r", "python", "-m", "buggy.agent_bridge", "--status")
	if i := slices.Index(with, "/r:/agent-records"); i < 1 || with[i-1] != "-v" {
		t.Errorf("no mount: %v", with)
	}
	if !slices.Contains(with, "BUGGY_AGENT_RECORDS=/agent-records") {
		t.Errorf("the bridge is not told where the records are: %v", with)
	}
	without := bridgeRunArgs(c, nil, "", "python")
	if slices.Contains(without, "-v") || slices.ContainsFunc(without, func(a string) bool { return strings.Contains(a, "AGENT_RECORDS") }) {
		t.Errorf("a mount without a folder: %v", without)
	}
}

func TestAgentSessions_WithoutStatusOneAttemptWithTheBridgesBudget(t *testing.T) {
	stackHome(t)
	rec := fakeStage(t, []stageStatus{{}})
	bridgeStatusFn = func(*compose.Compose, string, string, string, []byte) (stageStatus, error) {
		return stageStatus{}, errors.New("no docker")
	}
	if got := runAgentSessions(huntCompose(false), "acme", agentStageOptions{Attempts: 3}); got != "skipped" {
		t.Errorf("disprover = %q", got)
	}
	if len(rec.runs) != 1 || rec.runs[0].Share != 0 || rec.runs[0].Attempts != 1 {
		t.Errorf("runs: %+v", rec.runs)
	}
}

// A result as Claude Code 2.1 prints it with --output-format json (trimmed).
const claudeJSONSample = `{"type":"result","subtype":"success","is_error":false,"duration_ms":1897,` +
	`"duration_api_ms":697,"num_turns":1,"result":"ok","session_id":"2a3e","total_cost_usd":0.0196818,` +
	`"usage":{"input_tokens":2,"cache_creation_input_tokens":2433,"cache_read_input_tokens":649,` +
	`"output_tokens":4,"service_tier":"standard"},"terminal_reason":"completed","stop_reason":"end_turn"}`

func TestParseClaudeOutput(t *testing.T) {
	res, ok := parseClaudeOutput([]byte("noise from a hook\n" + claudeJSONSample + "\n"))
	if !ok || res.Result != "ok" || res.TotalCostUSD == nil || *res.TotalCostUSD != 0.0196818 {
		t.Fatalf("parsed %+v, %v", res, ok)
	}
	if res.Usage == nil || deref(res.Usage.CacheReadInputTokens) != 649 || deref(res.Usage.OutputTokens) != 4 {
		t.Errorf("usage %+v", res.Usage)
	}
	// Missing fields stay missing; text output is not a result.
	res, ok = parseClaudeOutput([]byte(`{"type":"result","result":"done"}`))
	if !ok || res.Usage != nil || res.TotalCostUSD != nil {
		t.Errorf("a result without usage: %+v, %v", res, ok)
	}
	if _, ok := parseClaudeOutput([]byte("All done.\n")); ok {
		t.Error("plain text was taken for a result")
	}
}

func TestAgentRunRecord_WhatIsHandedOverAndSummarised(t *testing.T) {
	res, _ := parseClaudeOutput([]byte(claudeJSONSample))
	res.Wall = 95 * time.Second
	run := claudeRun{Role: roleAgent, RunID: "r1", Session: "s1", Attempt: 2, Share: 100}
	rec := newAgentRunRecord("acme", run, time.Unix(1700000000, 0), res, true, nil,
		runCounts{Run: "r1", Calls: 42, Refused: 3, SigninCalls: 5})
	body, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	claude := doc["claude"].(map[string]any)
	usage := claude["usage"].(map[string]any)
	// The field names the Python summary reads (buggy/agent_records.py).
	if usage["input_tokens"] != 2.0 || usage["cache_read_input_tokens"] != 649.0 || claude["total_cost_usd"] != 0.0196818 {
		t.Errorf("claude section: %v", claude)
	}
	if doc["tool_calls"] != 42.0 || doc["signin_calls"] != 5.0 || doc["wall_seconds"] != 95.0 || doc["run"] != "r1" {
		t.Errorf("record: %v", doc)
	}
	if _, has := claude["result"]; has {
		t.Error("the agent's summary text is not stored with the cost")
	}
	line := sessionLine(rec)
	for _, want := range []string{"attempt 2", "42 tool calls (3 refused, 5 on sign-in)", "3084 input", "$0.02", "1m35s"} {
		if !strings.Contains(line, want) {
			t.Errorf("%q lacks %q", line, want)
		}
	}
	noCost := newAgentRunRecord("acme", claudeRun{Role: roleSkeptic}, time.Now(), claudeResult{}, false, errors.New("exit 1"), runCounts{})
	if noCost.Claude != nil || noCost.Exit != "error" || !strings.Contains(sessionLine(noCost), "cost not reported") {
		t.Errorf("a session without output: %+v %q", noCost, sessionLine(noCost))
	}
}

func TestClaudeMCPConfig_RunSettingsAndRecordsMount(t *testing.T) {
	stackHome(t)
	run := claudeRun{Role: roleSkeptic, RunID: "r1", Session: "s1", Attempt: 1, Attempts: 1, Share: 40, Web: true}
	body, err := claudeMCPConfig(dockerShaped(huntCompose(false)), "acme", run, "/home/me/.buggy/audit/acme/agent")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Servers map[string]struct {
			Args []string `json:"args"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	args := doc.Servers["buggy"].Args
	for _, want := range []string{"BUGGY_AGENT_RUN_ID=r1", "BUGGY_AGENT_SESSION=s1", "BUGGY_AGENT_CALL_SHARE=40", "BUGGY_AGENT_WEB=off", "BUGGY_AGENT_RECORDS=/agent-records"} {
		if i := slices.Index(args, want); i < 1 || args[i-1] != "-e" {
			t.Errorf("%s missing: %v", want, args)
		}
	}
	if i := slices.Index(args, "/home/me/.buggy/audit/acme/agent:/agent-records"); i < 1 || args[i-1] != "-v" {
		t.Errorf("the records folder is not mounted: %v", args)
	}
	tail := []string{"operator", "python", "-m", "buggy.agent_bridge", "--engagement", "acme", "--role", "skeptic"}
	if !slices.Equal(args[len(args)-len(tail):], tail) {
		t.Errorf("args do not end with the disprover's bridge command: %v", args)
	}
}

func TestClaudeArgsFor_RolesAndAttempts(t *testing.T) {
	skeptic := claudeArgsFor("/tmp/m.json", claudeRun{Role: roleSkeptic, Web: true})
	if flagValue(t, skeptic, "--tools") != "" || flagValue(t, skeptic, "--allowedTools") != "mcp__buggy" {
		t.Errorf("the disprover has no web: %v", skeptic)
	}
	if !strings.Contains(flagValue(t, skeptic, "-p"), "finding_challenge") {
		t.Errorf("the disprover is not told its job: %v", skeptic)
	}
	later := claudeArgsFor("/tmp/m.json", claudeRun{Role: roleAgent, Attempt: 2, Web: true})
	if !strings.Contains(flagValue(t, later, "-p"), "unproven") {
		t.Errorf("a later attempt is not told earlier conclusions are unproven: %v", later)
	}
	if flagValue(t, later, "--output-format") != "json" {
		t.Error("the session's usage is not asked for")
	}
}

func TestParseStatus(t *testing.T) {
	st, err := parseStatus([]byte("log line\n" + `{"halted": false, "budget_total": 300, "calls_used": 12, "calls_left": 288, "open_leads": 4, "to_challenge": 1, "runs": [{"run": "r1", "calls": 12, "refused": 2, "signin_calls": 1}]}` + "\n"))
	if err != nil || st.CallsLeft != 288 || st.OpenLeads != 4 || st.run("r1").SigninCalls != 1 || st.run("r9").Calls != 0 {
		t.Errorf("%+v, %v", st, err)
	}
	if _, err := parseStatus([]byte("Traceback ...")); err == nil {
		t.Error("a crash was read as a status")
	}
}

func TestBuiltinWantsDisprover(t *testing.T) {
	withClaude(t, false)
	if !builtinWantsDisprover(huntFlags{}) {
		t.Error("a built-in hunt runs the disprover even without the claude command (on LiteLLM)")
	}
	if builtinWantsDisprover(huntFlags{claudeCode: true}) {
		t.Error("the Claude Code path runs its own disprover, not the built-in one")
	}
	for _, f := range []huntFlags{{noAgent: true}, {lite: true}, {planOnly: true}} {
		if builtinWantsDisprover(f) {
			t.Errorf("no agent stage means no disprover: %+v", f)
		}
	}
}

// withClaude makes the `claude` command present or absent for one test.
func withClaude(t *testing.T, present bool) {
	t.Helper()
	prev := claudeLookPath
	t.Cleanup(func() { claudeLookPath = prev })
	claudeLookPath = func(string) (string, error) {
		if present {
			return "/usr/bin/claude", nil
		}
		return "", errors.New("not found")
	}
}

func TestChooseDisprover_RoutingRule(t *testing.T) {
	cases := []struct {
		model  string
		claude bool
		want   disprover
	}{
		{model: "", claude: true, want: disprover{}},
		{model: "opus", claude: true, want: disprover{Model: "opus"}},
		{model: "openai/gpt-5.5", claude: true, want: disprover{Model: "openai/gpt-5.5", LiteLLM: true}},
		{model: "", claude: false, want: disprover{LiteLLM: true}},
		{model: "gemini/gemini-2.5-pro", claude: false, want: disprover{Model: "gemini/gemini-2.5-pro", LiteLLM: true}},
	}
	for _, tc := range cases {
		got, err := chooseDisprover(tc.model, tc.claude)
		if err != nil || got != tc.want {
			t.Errorf("chooseDisprover(%q, claude=%v) = %+v, %v; want %+v", tc.model, tc.claude, got, err, tc.want)
		}
	}
	if _, err := chooseDisprover("opus", false); err == nil || !strings.Contains(err.Error(), "provider/model") {
		t.Errorf("a Claude Code model without claude must be refused with the way out, got %v", err)
	}
}

func TestDisproverModelHelp_StatesTheRoutingRule(t *testing.T) {
	for _, cmd := range []*cobra.Command{huntCmd, agentCmd} {
		usage := cmd.Flags().Lookup("disprover-model").Usage
		if !strings.Contains(cmd.Flags().FlagUsages(), "--disprover-model string ") {
			t.Errorf("%s --disprover-model help names its value wrongly:\n%s", cmd.Name(), cmd.Flags().FlagUsages())
		}
		for _, part := range []string{"LiteLLM model ID (provider/model", "Claude Code model", "Without the claude command"} {
			if !strings.Contains(usage, part) {
				t.Errorf("%s --disprover-model help does not say %q: %s", cmd.Name(), part, usage)
			}
		}
	}
}

func TestHunt_RefusesAClaudeCodeDisproverModelWithoutClaude(t *testing.T) {
	stackHome(t)
	withClaude(t, false)
	prevAgent, prevModel, prevOnboard := huntAgent, huntDisproverModel, runOnboardFn
	t.Cleanup(func() { huntAgent, huntDisproverModel, runOnboardFn = prevAgent, prevModel, prevOnboard })
	runOnboardFn = func(*cobra.Command, []string) error { return errors.New("the stack was being set up") }
	huntAgent, huntDisproverModel = agentBuiltin, "opus"
	err := runHunt(huntCmd, []string{"example.com"})
	if err == nil || !strings.Contains(err.Error(), "--disprover-model \"opus\" is a Claude Code model") {
		t.Fatalf("want the refusal before the stack starts, got %v", err)
	}
}

// fakeBuiltinStage captures what builtinDisproverStage dispatched.
func fakeBuiltinStage(t *testing.T, st stageStatus) (*[]claudeRun, *[]string) {
	t.Helper()
	prevRun, prevFinal, prevStatus := runClaudeFn, finalizeHuntFn, bridgeStatusFn
	t.Cleanup(func() { runClaudeFn, finalizeHuntFn, bridgeStatusFn = prevRun, prevFinal, prevStatus })
	runs := &[]claudeRun{}
	finalized := &[]string{}
	bridgeStatusFn = func(*compose.Compose, string, string, string, []byte) (stageStatus, error) {
		return st, nil
	}
	runClaudeFn = func(_ *compose.Compose, _ string, run claudeRun, _ string) (claudeResult, error) {
		*runs = append(*runs, run)
		return claudeResult{}, nil
	}
	finalizeHuntFn = func(_ *compose.Compose, slug, runner string, _ agentStageOptions, disprover string) error {
		*finalized = append(*finalized, slug+"|"+runner+"|"+disprover)
		return nil
	}
	return runs, finalized
}

func TestBuiltinDisproverStage_ChallengesFindingsThenFinalizesAsBuiltin(t *testing.T) {
	stackHome(t)
	runs, finalized := fakeBuiltinStage(t, stageStatus{ToChallenge: 2})
	if err := builtinDisproverStage(huntCompose(false), "acme",
		agentStageOptions{FailOn: "high", AuditDir: t.TempDir(), Disprover: disprover{Model: "opus-x"}}); err != nil {
		t.Fatalf("builtinDisproverStage: %v", err)
	}
	if len(*runs) != 1 || (*runs)[0].Role != roleSkeptic {
		t.Fatalf("want one skeptic session, got %+v", *runs)
	}
	if (*runs)[0].Model != "opus-x" {
		t.Errorf("the disprover model must reach the skeptic run, got %q", (*runs)[0].Model)
	}
	if !slices.Equal(*finalized, []string{"acme|builtin|ran"}) {
		t.Errorf("finalized = %v, want the builtin runner and a disprover that ran", *finalized)
	}
}

func TestBuiltinDisproverStage_NoFindingSkipsSkepticStillFinalizes(t *testing.T) {
	stackHome(t)
	runs, finalized := fakeBuiltinStage(t, stageStatus{ToChallenge: 0})
	if err := builtinDisproverStage(huntCompose(false), "acme",
		agentStageOptions{AuditDir: t.TempDir()}); err != nil {
		t.Fatalf("builtinDisproverStage: %v", err)
	}
	if len(*runs) != 0 {
		t.Errorf("no finding to challenge: the skeptic must not run, got %+v", *runs)
	}
	if !slices.Equal(*finalized, []string{"acme|builtin|nothing"}) {
		t.Errorf("finalized = %v, want the builtin runner and disprover nothing", *finalized)
	}
}

func TestBuiltinDisproverStage_RunsOnLiteLLMNotClaudeCode(t *testing.T) {
	stackHome(t)
	rec := fakeStage(t, []stageStatus{{ToChallenge: 2}})
	prev := runLiteLLMFn
	t.Cleanup(func() { runLiteLLMFn = prev })
	var onLiteLLM []claudeRun
	runLiteLLMFn = func(_ *compose.Compose, _ string, run claudeRun, _ string) (claudeResult, error) {
		onLiteLLM = append(onLiteLLM, run)
		return claudeResult{Type: "result"}, nil
	}
	skeptic := disprover{Model: "openai/gpt-5.5", LiteLLM: true}
	if err := builtinDisproverStage(huntCompose(false), "acme",
		agentStageOptions{AuditDir: t.TempDir(), Disprover: skeptic}); err != nil {
		t.Fatalf("builtinDisproverStage: %v", err)
	}
	if len(rec.runs) != 0 || len(onLiteLLM) != 1 || onLiteLLM[0].Model != "openai/gpt-5.5" {
		t.Fatalf("want one LiteLLM skeptic on the model and no Claude Code: claude %+v, litellm %+v", rec.runs, onLiteLLM)
	}
	if len(rec.records) != 1 || rec.records[0].Runner != runnerLiteLLM || rec.records[0].Role != roleSkeptic {
		t.Errorf("the session's line must name the LiteLLM runner: %+v", rec.records)
	}
	if line := sessionLine(rec.records[0]); !strings.HasPrefix(line, "LiteLLM disprover:") {
		t.Errorf("the summary names the wrong runner: %q", line)
	}
}

// TestHelperContainerRuntime is not a test on its own: TestRunLiteLLMSkeptic
// runs this test binary as the container runtime, and it answers as the bridge.
func TestHelperContainerRuntime(t *testing.T) {
	argsFile := os.Getenv("BUGGY_FAKE_RUNTIME_ARGS")
	if argsFile == "" {
		return
	}
	argv := os.Args[slices.Index(os.Args, "--")+1:]
	if err := os.WriteFile(argsFile, []byte(strings.Join(argv, "\n")), 0o600); err != nil {
		os.Exit(3)
	}
	if os.Getenv("BUGGY_FAKE_RUNTIME_FAIL") != "" {
		fmt.Fprintln(os.Stderr, "buggy.skeptic_llm: the disprover's model failed: 401 from the provider")
		os.Exit(1)
	}
	fmt.Println(`{"type": "result", "num_turns": 4, "usage": {"input_tokens": 400, "output_tokens": 40}, "result": "F-1: stands"}`)
	os.Exit(0)
}

func TestRunLiteLLMSkeptic(t *testing.T) {
	stackHome(t)
	argsFile := filepath.Join(t.TempDir(), "argv")
	t.Setenv("BUGGY_FAKE_RUNTIME_ARGS", argsFile)
	c := huntCompose(false)
	c.Runtime = runtime.Runtime{Bin: os.Args[0], ComposeArgs: []string{"-test.run=^TestHelperContainerRuntime$", "--", "compose"}}
	run := claudeRun{Role: roleSkeptic, RunID: "r1", Session: "s1", Attempt: 1, Attempts: 1, Share: 26,
		Model: "openai/gpt-5.5", LiteLLM: true}

	res, err := runLiteLLMSkeptic(c, "acme", run, "")
	if err != nil || res.NumTurns == nil || *res.NumTurns != 4 || deref(res.Usage.InputTokens) != 400 {
		t.Fatalf("the session's result was not read: %+v, %v", res, err)
	}
	body, _ := os.ReadFile(argsFile)
	argv := strings.Split(string(body), "\n")
	want := []string{"operator", "python", "-m", "buggy.agent_bridge", "--engagement", "acme",
		"--role", "skeptic", "--llm", "--model", "openai/gpt-5.5"}
	if !slices.Equal(argv[len(argv)-len(want):], want) {
		t.Errorf("not the bridge's LiteLLM disprover in the operator container: %v", argv)
	}
	for _, env := range []string{"BUGGY_AGENT_WEB=off", "BUGGY_AGENT_CALL_SHARE=26", "BUGGY_AGENT_RUN_ID=r1"} {
		if !slices.Contains(argv, env) {
			t.Errorf("the run's setting %s is not passed: %v", env, argv)
		}
	}

	t.Setenv("BUGGY_FAKE_RUNTIME_FAIL", "1")
	if _, err := runLiteLLMSkeptic(c, "acme", run, ""); err == nil || !strings.Contains(err.Error(), "401 from the provider") {
		t.Errorf("a failed model must surface the bridge's reason, got %v", err)
	}
}
