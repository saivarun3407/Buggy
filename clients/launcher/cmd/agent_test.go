package cmd

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/saivarun3407/buggy/clients/launcher/internal/compose"
)

func TestChooseAgentDriver(t *testing.T) {
	signedIn := cliStatus{Installed: true, SignedIn: true}
	installed := cliStatus{Installed: true}
	cases := []struct {
		name                   string
		mode, preferred        string
		lite, noAgent, noModel bool
		claude, codex          cliStatus
		want                   string
		wantErr                string
	}{
		{name: "auto: no key, claude signed in", mode: "auto", noModel: true, claude: signedIn, want: driverClaude},
		{name: "default is auto", mode: "", noModel: true, claude: signedIn, want: driverClaude},
		{name: "auto: an API key wins", mode: "auto", claude: signedIn, codex: signedIn},
		{name: "auto: nothing installed", mode: "auto", noModel: true},
		{name: "auto: only codex", mode: "auto", noModel: true, codex: signedIn, want: driverCodex},
		{name: "auto: signed-in codex over a signed-out claude", mode: "auto", noModel: true,
			claude: installed, codex: signedIn, want: driverCodex},
		{name: "auto: the setup choice wins", mode: "auto", noModel: true, preferred: driverCodex,
			claude: signedIn, codex: installed, want: driverCodex},
		{name: "auto: --no-agent wins", mode: "auto", noAgent: true, noModel: true, claude: signedIn},
		{name: "auto: --lite has no gateway", mode: "auto", lite: true, noModel: true, claude: signedIn},
		{name: "builtin never uses one", mode: "builtin", noModel: true, claude: signedIn},
		{name: "explicit claude, even with a key", mode: "claude-code", claude: installed, want: driverClaude},
		{name: "explicit codex", mode: "codex", codex: installed, want: driverCodex},
		{name: "explicit without claude", mode: "claude-code", codex: signedIn, wantErr: "`claude` command is not on PATH"},
		{name: "explicit without codex", mode: "codex", claude: signedIn, wantErr: "`codex` command is not on PATH"},
		{name: "explicit with --lite", mode: "claude-code", lite: true, claude: signedIn, wantErr: "full stack"},
		{name: "explicit with --no-agent", mode: "codex", noAgent: true, codex: signedIn, wantErr: "contradict"},
		{name: "unknown mode", mode: "gpt", wantErr: "must be auto, builtin, claude-code or codex"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			status := func() (cliStatus, cliStatus) { return tc.claude, tc.codex }
			got, err := chooseAgentDriver(tc.mode, tc.lite, tc.noAgent, tc.noModel, tc.preferred, status)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("error = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}
}

func flagValue(t *testing.T, args []string, flag string) string {
	t.Helper()
	i := slices.Index(args, flag)
	if i < 0 || i+1 >= len(args) {
		t.Fatalf("%s missing in %v", flag, args)
	}
	return args[i+1]
}

// Claude Code must get nothing but the bridge and, of its own built-in tools,
// web search alone: no shell, no WebFetch (a direct path from this machine to
// the target), no other MCP server of this machine.
func TestClaudeArgs_OnlyTheBridge(t *testing.T) {
	args := claudeArgs("/tmp/x/mcp.json", true)
	at := func(flag string) string { return flagValue(t, args, flag) }
	if at("--tools") != "WebSearch" {
		t.Errorf("the only built-in tool must be web search: --tools %q", at("--tools"))
	}
	if at("--allowedTools") != "mcp__buggy,WebSearch" {
		t.Errorf("--allowedTools = %q", at("--allowedTools"))
	}
	for _, flag := range []string{"--tools", "--allowedTools"} {
		for _, builtin := range []string{"WebFetch", "Bash", "Read", "Write", "Edit", "default"} {
			if strings.Contains(at(flag), builtin) {
				t.Errorf("%s %q enables %s", flag, at(flag), builtin)
			}
		}
	}
	if slices.Contains(args, "--disallowedTools") || slices.Contains(args, "--restricted") {
		t.Errorf("unexpected tool flags: %v", args)
	}
	if at("--mcp-config") != "/tmp/x/mcp.json" || !slices.Contains(args, "--strict-mcp-config") {
		t.Errorf("the MCP configuration is not exclusive: %v", args)
	}
	if !strings.Contains(at("-p"), "engagement_brief") {
		t.Errorf("the prompt does not send the agent to the brief: %q", at("-p"))
	}
	for _, forbidden := range []string{"--dangerously-skip-permissions", "bypassPermissions"} {
		if slices.Contains(args, forbidden) {
			t.Errorf("%s must never be passed", forbidden)
		}
	}
}

// --no-web: no built-in tool at all, only the bridge allowed.
func TestClaudeArgs_SkepticRunsOnTheDisproverModel(t *testing.T) {
	withModel := claudeArgsFor("cfg.json", claudeRun{Role: roleSkeptic, Attempt: 1, Model: "opus-x"})
	if flagValue(t, withModel, "--model") != "opus-x" {
		t.Errorf("a skeptic with a disprover model must pass --model: %v", withModel)
	}
	noModel := claudeArgsFor("cfg.json", claudeRun{Role: roleSkeptic, Attempt: 1})
	if slices.Contains(noModel, "--model") {
		t.Errorf("a skeptic without a disprover model keeps the default: %v", noModel)
	}
	// Only the disprover overrides the model; an agent run never does.
	agent := claudeArgsFor("cfg.json", claudeRun{Role: roleAgent, Attempt: 1, Model: "opus-x"})
	if slices.Contains(agent, "--model") {
		t.Errorf("an agent run must keep the default model: %v", agent)
	}
}

func TestDisproverModel_FlagThenEnvThenDefault(t *testing.T) {
	t.Setenv("BUGGY_DISPROVER_MODEL", "from-env")
	if got := disproverModel("from-flag"); got != "from-flag" {
		t.Errorf("the flag must win over the env: %q", got)
	}
	if got := disproverModel(""); got != "from-env" {
		t.Errorf("an empty flag falls back to BUGGY_DISPROVER_MODEL: %q", got)
	}
	t.Setenv("BUGGY_DISPROVER_MODEL", "")
	if got := disproverModel(""); got != "" {
		t.Errorf("no flag and no env means the agent's own model: %q", got)
	}
}

func TestClaudeArgs_NoWebHasNoBuiltinTools(t *testing.T) {
	args := claudeArgs("/tmp/x/mcp.json", false)
	if got := flagValue(t, args, "--tools"); got != "" {
		t.Errorf("built-in tools are not disabled: --tools %q", got)
	}
	if got := flagValue(t, args, "--allowedTools"); got != "mcp__buggy" {
		t.Errorf("--allowedTools = %q", got)
	}
	if flagValue(t, args, "--mcp-config") != "/tmp/x/mcp.json" || !slices.Contains(args, "--strict-mcp-config") {
		t.Errorf("the MCP configuration is not exclusive: %v", args)
	}
	for _, arg := range args[:len(args)-1] {
		if strings.Contains(arg, "WebSearch") || strings.Contains(arg, "WebFetch") {
			t.Errorf("a web tool is named with --no-web: %v", args)
		}
	}
}

func bridgeArgs(t *testing.T, web bool) []string {
	t.Helper()
	body, err := claudeMCPConfig(dockerShaped(huntCompose(false)), "acme", claudeRun{Role: roleAgent, Web: web}, "")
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
	return doc.Servers["buggy"].Args
}

// --no-web also tells the bridge to leave research_fetch out.
func TestClaudeMCPConfig_NoWebHidesResearchFetch(t *testing.T) {
	stackHome(t)
	off := bridgeArgs(t, false)
	if i := slices.Index(off, "BUGGY_AGENT_WEB=off"); i < 1 || off[i-1] != "-e" {
		t.Errorf("the bridge is not told to drop research_fetch: %v", off)
	}
	tail := []string{"operator", "python", "-m", "buggy.agent_bridge", "--engagement", "acme"}
	if !slices.Equal(off[len(off)-len(tail):], tail) {
		t.Errorf("args do not end with the bridge command: %v", off)
	}
	if on := bridgeArgs(t, true); slices.ContainsFunc(on, func(a string) bool { return strings.Contains(a, "BUGGY_AGENT_WEB") }) {
		t.Errorf("web access is the default, yet the bridge is told otherwise: %v", on)
	}
}

func TestClaudeMCPConfig_StartsTheBridgeInTheOperatorContainer(t *testing.T) {
	stackHome(t)
	body, err := claudeMCPConfig(dockerShaped(huntCompose(false)), "acme", claudeRun{Role: roleAgent, Web: true}, "")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Servers map[string]struct {
			Command string            `json:"command"`
			Args    []string          `json:"args"`
			Env     map[string]string `json:"env"`
		} `json:"mcpServers"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		t.Fatal(err)
	}
	if len(doc.Servers) != 1 {
		t.Fatalf("want exactly one server, got %v", doc.Servers)
	}
	server := doc.Servers["buggy"]
	if server.Command != "docker" {
		t.Errorf("command = %q", server.Command)
	}
	tail := []string{"run", "--rm", "-T", "operator", "python", "-m", "buggy.agent_bridge", "--engagement", "acme"}
	if len(server.Args) < len(tail) || !slices.Equal(server.Args[len(server.Args)-len(tail):], tail) {
		t.Errorf("args do not end with the bridge command:\n got %v\nwant ...%v", server.Args, tail)
	}
	if !slices.Contains(server.Args, "operator") || !slices.Contains(server.Args, "--profile") {
		t.Errorf("the operator profile is missing: %v", server.Args)
	}
	// The file is read by another program: it names the stack and nothing
	// else. No secret, and nothing of the launcher's own environment.
	for name := range server.Env {
		if !bridgeEnvName(name) {
			t.Errorf("%s does not belong in the MCP config", name)
		}
	}
}

func TestBridgeEnvName(t *testing.T) {
	for _, name := range []string{"BUGGY_HOME", "BUGGY_STACK_NAME", "BUGGY_VERSION", "COMPOSE_PROJECT_NAME", "DOCKER_HOST"} {
		if !bridgeEnvName(name) {
			t.Errorf("%s is needed to select the stack", name)
		}
	}
	for _, name := range []string{
		"BUGGY_STACK_MCP_TOKEN", "SANDBOX_TOKEN", "BUGGY_AUDIT_HMAC_KEY", "ANTHROPIC_API_KEY",
		"AWS_SECRET_ACCESS_KEY", "GITHUB_TOKEN", "BUGGY_NEO4J_PASSWORD", "PATH", "HOME",
	} {
		if bridgeEnvName(name) {
			t.Errorf("%s must not be written into the MCP config", name)
		}
	}
}

func TestHuntOperatorCommand_ClaudeCodeStopsBeforeBuiltinAgents(t *testing.T) {
	argv := huntOperatorCommand([]string{"example.com"}, huntFlags{mode: "enforce", claudeCode: true})
	if !slices.Contains(argv, "--no-agent") {
		t.Errorf("--no-agent missing: %v", argv)
	}
	if !(huntFlags{claudeCode: true}).skipsModelAuth() {
		t.Error("a Claude Code hunt must not stop at the model wizard")
	}
}

func TestHuntPointer_RoundTripAndRejects(t *testing.T) {
	dir := t.TempDir()
	name, err := newHuntPointer()
	if err != nil || !strings.HasPrefix(name, ".hunt-") || !strings.HasSuffix(name, ".json") {
		t.Fatalf("pointer name %q, %v", name, err)
	}
	other, _ := newHuntPointer()
	if other == name {
		t.Fatal("pointer names repeat")
	}
	write := func(body string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"engagement": "acme-prod"}`)
	if got := readHuntPointer(dir, name); got != "acme-prod" {
		t.Errorf("got %q", got)
	}
	if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
		t.Error("the pointer file was not removed")
	}
	for _, body := range []string{`{"engagement": "../etc"}`, `{"engagement": ""}`, `not json`, `{}`} {
		write(body)
		if got := readHuntPointer(dir, name); got != "" {
			t.Errorf("%s gave %q", body, got)
		}
	}
	if got := readHuntPointer(dir, name); got != "" {
		t.Errorf("an absent file gave %q", got)
	}
}

func TestClaudeAgentStage_FinalizesEvenWhenClaudeFails(t *testing.T) {
	stackHome(t)
	fakeStage(t, []stageStatus{{BudgetTotal: 300, CallsLeft: 300, OpenLeads: 4}})

	var ran, finalized []string
	var webs []bool
	runClaudeFn = func(_ *compose.Compose, slug string, run claudeRun, _ string) (claudeResult, error) {
		ran = append(ran, slug)
		webs = append(webs, run.Web)
		return claudeResult{}, errors.New("exit status 1")
	}
	finalizeHuntFn = func(_ *compose.Compose, slug, runner string, opts agentStageOptions, disprover string) error {
		finalized = append(finalized, slug+"|"+runner+"|"+opts.FailOn+"|"+disprover)
		return nil
	}
	if err := claudeAgentStage(huntCompose(false), "acme", agentStageOptions{FailOn: "high", Web: true, Attempts: 3}); err != nil {
		t.Fatalf("a Claude Code failure must not fail the run by itself: %v", err)
	}
	// A failed session is not retried: a sign-in problem would fail every attempt.
	if !slices.Equal(ran, []string{"acme"}) || !slices.Equal(finalized, []string{"acme|claude-code|high|nothing"}) {
		t.Errorf("ran %v, finalized %v", ran, finalized)
	}
	if err := claudeAgentStage(huntCompose(false), "acme", agentStageOptions{Attempts: 3}); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(webs, []bool{true, false}) {
		t.Errorf("--no-web did not reach Claude Code's start: %v", webs)
	}

	ran, finalized = nil, nil
	if err := claudeAgentStage(huntCompose(false), "../x", agentStageOptions{Web: true}); err == nil {
		t.Error("a path was accepted as an engagement name")
	}
	if len(ran)+len(finalized) != 0 {
		t.Error("something ran for an invalid engagement name")
	}
}
