package cmd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/saivarun3407/buggy/clients/launcher/internal/config"
)

// Codex must get nothing but the bridge: the operator's own config and MCP
// servers ignored, its shell and other built-ins off, web search disabled.
func TestCodexArgs_OnlyTheBridge(t *testing.T) {
	args := codexArgs("/w", "/w/last.txt", "docker", []string{"compose", "run", "it's"},
		map[string]string{"BUGGY_HOME": `/h "q"`}, claudeRun{Role: roleAgent, Attempt: 1})
	joined := strings.Join(args, "\n")
	for _, want := range []string{
		"exec", "--ignore-user-config", "--ephemeral", "--json",
		`approval_policy="never"`, `sandbox_mode="read-only"`, `web_search="disabled"`,
		`mcp_servers.buggy.command="docker"`,
		`mcp_servers.buggy.args=["compose", "run", "it's"]`,
		`mcp_servers.buggy.env={ "BUGGY_HOME" = "/h \"q\"" }`,
		"features.shell_tool=false", "features.unified_exec=false", "features.browser_use=false",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("codex args lack %q:\n%s", want, joined)
		}
	}
	if !strings.HasPrefix(args[len(args)-1], claudeSystem) || !strings.Contains(args[len(args)-1], claudePrompt) {
		t.Errorf("the prompt must carry the system text and the task: %q", args[len(args)-1])
	}
	if slices.Contains(args, "--model") {
		t.Error("an agent session keeps the default model")
	}
	skeptic := codexArgs("/w", "/w/l", "docker", nil, nil, claudeRun{Role: roleSkeptic, Model: "gpt-x"})
	if flagValue(t, skeptic, "--model") != "gpt-x" || !strings.Contains(skeptic[len(skeptic)-1], skepticPrompt) {
		t.Errorf("the disprover runs its own prompt on its own model: %v", skeptic)
	}
}

func TestParseCodexEvents(t *testing.T) {
	out := []byte(`{"type":"thread.started"}
{"type":"turn.completed","usage":{"input_tokens":1000,"cached_input_tokens":400,"output_tokens":50}}
not json
{"type":"turn.completed","usage":{"input_tokens":200,"cached_input_tokens":0,"output_tokens":10}}
`)
	usage, ok := parseCodexEvents(out)
	if !ok || deref(usage.InputTokens) != 800 || deref(usage.CacheReadInputTokens) != 400 || deref(usage.OutputTokens) != 60 {
		t.Fatalf("usage = %+v, ok = %v", usage, ok)
	}
	if _, ok := parseCodexEvents([]byte("{}\n")); ok {
		t.Error("no usage event means no usage")
	}
}

func TestCodexBridgeIsToldWhoIsActing(t *testing.T) {
	env := claudeRun{Role: roleAgent, Driver: driverCodex, Web: true}.bridgeEnv()
	if env[driverEnvKey] != driverCodex || env[webEnvKey] != "off" {
		t.Errorf("bridge env = %v", env)
	}
	if _, ok := (claudeRun{Role: roleAgent, Web: true}).bridgeEnv()[driverEnvKey]; ok {
		t.Error("a Claude Code run names no driver")
	}
}

func withHome(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("BUGGY_HOME", home)
	return home
}

func stubCLIs(t *testing.T, claude, codex cliStatus) {
	t.Helper()
	prevClaude, prevCodex := claudeStatusFn, codexStatusFn
	claudeStatusFn = func() cliStatus { return claude }
	codexStatusFn = func() cliStatus { return codex }
	t.Cleanup(func() { claudeStatusFn, codexStatusFn = prevClaude, prevCodex })
}

func TestSubscriptionSetupRecordsTheChoice(t *testing.T) {
	home := withHome(t)
	stubCLIs(t, cliStatus{}, cliStatus{Installed: true, SignedIn: true})
	if err := runSubscriptionSetup(); err != nil {
		t.Fatal(err)
	}
	env, err := config.LoadEnv(filepath.Join(home, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	if env[reconOnlyKey] != setupSubscription || env[driverEnvKey] != driverCodex {
		t.Fatalf(".env = %v", env)
	}
	if !isSubscriptionEnv() || !noModelSetup() || isReconOnlyEnv() || preferredDriver() != driverCodex {
		t.Error("a subscription install has no model of its own and is not recon-only")
	}
}

func TestSubscriptionSetupAsksWhenBothAreInstalled(t *testing.T) {
	withHome(t)
	stubCLIs(t, cliStatus{Installed: true, SignedIn: true}, cliStatus{Installed: true, SignedIn: true})
	prev := chooseDriverFn
	asked := ""
	chooseDriverFn = func(suggested string, _, _ cliStatus) (string, error) {
		asked = suggested
		return driverCodex, nil
	}
	t.Cleanup(func() { chooseDriverFn = prev })
	if err := runSubscriptionSetup(); err != nil {
		t.Fatal(err)
	}
	if asked != driverClaude || preferredDriver() != driverCodex {
		t.Fatalf("suggested %q, kept %q", asked, preferredDriver())
	}
}

func TestSubscriptionSetupWithNothingInstalled(t *testing.T) {
	withHome(t)
	stubCLIs(t, cliStatus{}, cliStatus{})
	if err := runSubscriptionSetup(); err != nil {
		t.Fatal(err)
	}
	if !isSubscriptionEnv() || preferredDriver() != "" {
		t.Error("the choice is recorded even before a CLI is installed")
	}
}

func TestOnboardChoosingTheSubscriptionRecordsTheDriver(t *testing.T) {
	home := withHome(t)
	stubCLIs(t, cliStatus{Installed: true, SignedIn: true}, cliStatus{})
	var sawClaude, sawCodex cliStatus
	prev := chooseModelSourceFn
	chooseModelSourceFn = func(claude, codex cliStatus) (bool, string, error) {
		sawClaude, sawCodex = claude, codex
		return true, driverClaude, nil
	}
	t.Cleanup(func() { chooseModelSourceFn = prev })
	if err := runOnboard(nil, nil); err != nil {
		t.Fatal(err)
	}
	// The wizard detects the subscriptions before asking.
	if !sawClaude.SignedIn || sawCodex.Installed {
		t.Errorf("detection not passed to the question: claude=%+v codex=%+v", sawClaude, sawCodex)
	}
	body, _ := os.ReadFile(filepath.Join(home, ".env"))
	if !strings.Contains(string(body), driverEnvKey+"="+driverClaude) {
		t.Fatalf(".env = %s", body)
	}
}

func TestChooseModelSourceShapesTheQuestion(t *testing.T) {
	// Nothing installed: no question, straight to the API key flow.
	useSub, _, err := chooseModelSource(cliStatus{}, cliStatus{})
	if err != nil || useSub {
		t.Fatalf("no subscription: useSub=%v err=%v", useSub, err)
	}
}

func TestStartRefusesOnASubscriptionInstall(t *testing.T) {
	withHome(t)
	stubCLIs(t, cliStatus{Installed: true, SignedIn: true}, cliStatus{})
	if err := writeSubscriptionEnv(driverClaude); err != nil {
		t.Fatal(err)
	}
	_, _, err := prepareStackFor(nil, false)
	if err == nil || !strings.Contains(err.Error(), "needs an API key") || !strings.Contains(err.Error(), "buggy hunt") {
		t.Fatalf("err = %v", err)
	}
}

func TestDoctorSaysWhoRunsTheAgentStage(t *testing.T) {
	signed := func() cliStatus { return cliStatus{Installed: true, SignedIn: true} }
	out := func() cliStatus { return cliStatus{Installed: true} }
	none := func() cliStatus { return cliStatus{} }
	cases := []struct {
		env           map[string]string
		claude, codex func() cliStatus
		status, has   string
	}{
		{map[string]string{"ANTHROPIC_API_KEY": "x"}, none, none, doctorOK, "API key"},
		{map[string]string{reconOnlyKey: setupSubscription}, signed, none, doctorOK, "Claude Code subscription"},
		{map[string]string{reconOnlyKey: setupSubscription, driverEnvKey: driverCodex}, signed, out, doctorWarn, "Codex subscription, but it is not signed in"},
		{map[string]string{}, none, none, doctorWarn, "neither Claude Code nor Codex"},
	}
	for _, tc := range cases {
		got := checkDoctorAgentStage(tc.env, tc.claude, tc.codex)
		if got.Status != tc.status || !strings.Contains(got.Detail, tc.has) {
			t.Errorf("env %v: %+v", tc.env, got)
		}
	}
}

func TestEnsureStackSecretsReplacesDefaults(t *testing.T) {
	home := withHome(t)
	path := filepath.Join(home, ".env")
	// A .env where the backfill left compose defaults for the LLM keys.
	if err := os.WriteFile(path, []byte("BUGGY_HOME="+home+"\nLITELLM_MASTER_KEY=sk-buggy-master\nLITELLM_SALT_KEY=sk-buggy-salt-change-me\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env, _ := config.LoadEnv(path)
	if _, err := config.EnsureStackSecrets(path, env); err != nil {
		t.Fatal(err)
	}
	if config.IsInsecure("LITELLM_MASTER_KEY", env["LITELLM_MASTER_KEY"]) ||
		config.IsInsecure("LITELLM_SALT_KEY", env["LITELLM_SALT_KEY"]) {
		t.Fatalf("defaults not replaced: master=%q salt=%q", env["LITELLM_MASTER_KEY"], env["LITELLM_SALT_KEY"])
	}
	if err := checkDefaultCredentials(env); err != nil {
		t.Errorf("default-credentials check still fails: %v", err)
	}
}

func TestSubscriptionSetupGeneratesStackSecrets(t *testing.T) {
	home := withHome(t)
	stubCLIs(t, cliStatus{Installed: true, SignedIn: true}, cliStatus{})
	if err := runSubscriptionSetup(); err != nil {
		t.Fatal(err)
	}
	env, err := config.LoadEnv(filepath.Join(home, ".env"))
	if err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"LITELLM_MASTER_KEY", "LITELLM_SALT_KEY", "POSTGRES_PASSWORD",
		"NEO4J_PASSWORD", "SANDBOX_TOKEN", "EGRESS_GUARD_TOKEN", "BUGGY_STACK_MCP_TOKEN", "BUGGY_AUDIT_HMAC_KEY"} {
		if strings.TrimSpace(env[key]) == "" {
			t.Errorf("stack secret %s was not generated", key)
		}
	}
	if !strings.HasPrefix(env["LITELLM_MASTER_KEY"], "sk-") {
		t.Errorf("LITELLM_MASTER_KEY lacks the sk- prefix: %q", env["LITELLM_MASTER_KEY"])
	}
	// checkDefaultCredentials, which rejected recon before, now passes.
	if err := checkDefaultCredentials(env); err != nil {
		t.Errorf("default-credentials check still fails: %v", err)
	}
}

func TestReconServicesExcludeTheModelStack(t *testing.T) {
	has := func(s string) bool { return slices.Contains(reconServices, s) }
	for _, needed := range []string{"pipeline", "pipeline-mcp", "capture-mcp", "scope-mcp", "browser-mcp", "egress-guard"} {
		if !has(needed) {
			t.Errorf("recon needs %s", needed)
		}
	}
	for _, excluded := range []string{"litellm", "langgraph", "skillogy"} {
		if has(excluded) {
			t.Errorf("recon must not wait on %s", excluded)
		}
	}
}
