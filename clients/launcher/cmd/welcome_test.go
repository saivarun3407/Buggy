package cmd

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/spf13/cobra"
)

func TestEngagementSlugAndTarget(t *testing.T) {
	for in, want := range map[string]string{"": "test", "  ": "test", "My Shop!": "my-shop", "acme.prod": "acme.prod"} {
		if got := engagementSlug(in); got != want {
			t.Errorf("engagementSlug(%q) = %q, want %q", in, got, want)
		}
	}
	for in, want := range map[string]string{"": "", "example.com": "https://example.com", "http://a.test/x": "http://a.test/x"} {
		if got := normalizeTarget(in); got != want {
			t.Errorf("normalizeTarget(%q) = %q, want %q", in, got, want)
		}
	}
}

// guided wires the start's seams and returns which path ran.
func guided(t *testing.T, answers startAnswers) (*string, *[]string) {
	t.Helper()
	ran, hunted := "", []string{}
	prevAsk, prevHunt, prevChat, prevTUI, prevConsole := askStartFn, runHuntFn, runChatFn, runBuiltinT, runConsoleFn
	askStartFn = func() (startAnswers, error) { return answers, nil }
	runHuntFn = func(_ *cobra.Command, args []string) error { ran, hunted = "hunt", args; return nil }
	runChatFn = func(_ *cobra.Command, name string) error { ran = "chat:" + name; return nil }
	runBuiltinT = func(*cobra.Command, []string) error { ran = "tui"; return nil }
	runConsoleFn = func(_ *cobra.Command, name, url string) error { ran = "console:" + name + ":" + url; return nil }
	prevName, prevYes := huntEngagement, huntYes
	t.Cleanup(func() {
		askStartFn, runHuntFn, runChatFn, runBuiltinT, runConsoleFn = prevAsk, prevHunt, prevChat, prevTUI, prevConsole
		huntEngagement, huntYes = prevName, prevYes
	})
	return &ran, &hunted
}

func TestGuidedStartOnASubscriptionOpensTheConsole(t *testing.T) {
	withHome(t)
	if err := writeSubscriptionEnv(driverClaude); err != nil {
		t.Fatal(err)
	}
	ran, _ := guided(t, startAnswers{Name: "shop", URL: "https://shop.example"})
	if err := runGuidedStart(nil, nil); err != nil || *ran != "console:shop:https://shop.example" {
		t.Fatalf("ran %q, err %v", *ran, err)
	}
	ran, _ = guided(t, startAnswers{Name: "test"})
	if err := runGuidedStart(nil, nil); err != nil || *ran != "console:test:" {
		t.Fatalf("ran %q, err %v", *ran, err)
	}
}

func TestGuidedStartOnAKeyInstallHuntsAURL(t *testing.T) {
	home := withHome(t)
	if err := os.WriteFile(filepath.Join(home, ".env"), []byte("BUGGY_HOME="+home+"\nANTHROPIC_API_KEY=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ran, hunted := guided(t, startAnswers{Name: "shop", URL: "https://shop.example"})
	if err := runGuidedStart(nil, nil); err != nil {
		t.Fatal(err)
	}
	if *ran != "hunt" || !slices.Equal(*hunted, []string{"https://shop.example"}) || huntEngagement != "shop" || !huntYes {
		t.Fatalf("ran %q %v as %q (yes %v)", *ran, *hunted, huntEngagement, huntYes)
	}
}

func TestGuidedStartOnAKeyInstallOpensTheTerminalApp(t *testing.T) {
	home := withHome(t)
	if err := os.WriteFile(filepath.Join(home, ".env"), []byte("BUGGY_HOME="+home+"\nANTHROPIC_API_KEY=x\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	ran, _ := guided(t, startAnswers{Name: "test"})
	if err := runGuidedStart(nil, nil); err != nil || *ran != "tui" {
		t.Fatalf("ran %q, err %v", *ran, err)
	}
}

func TestGuidedStartRunsSetupFirst(t *testing.T) {
	withHome(t)
	stubCLIs(t, cliStatus{Installed: true, SignedIn: true}, cliStatus{})
	prevAsk := chooseModelSourceFn
	chooseModelSourceFn = func(_, _ cliStatus) (bool, string, error) { return true, driverClaude, nil }
	t.Cleanup(func() { chooseModelSourceFn = prevAsk })
	ran, _ := guided(t, startAnswers{Name: "test"})
	if err := runGuidedStart(nil, nil); err != nil {
		t.Fatal(err)
	}
	if !isSubscriptionEnv() || *ran != "console:test:" {
		t.Fatalf("subscription %v, ran %q", isSubscriptionEnv(), *ran)
	}
}

func TestChatEngagements(t *testing.T) {
	control := t.TempDir()
	for i, name := range []string{"old", "new", "noscope"} {
		dir := filepath.Join(control, name)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if name == "noscope" {
			continue
		}
		roe := filepath.Join(dir, "roe.json")
		if err := os.WriteFile(roe, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
		at := time.Now().Add(time.Duration(i) * time.Minute)
		_ = os.Chtimes(roe, at, at)
	}
	if got := chatEngagements(control); !slices.Equal(got, []string{"new", "old"}) {
		t.Fatalf("chatEngagements = %v", got)
	}
	if got, err := chooseChatEngagement("old", []string{"new", "old"}); err != nil || got != "old" {
		t.Fatalf("named engagement: %q %v", got, err)
	}
	if got, err := chooseChatEngagement("test", []string{"only"}); err != nil || got != "only" {
		t.Fatalf("the only engagement: %q %v", got, err)
	}
	if _, err := chooseChatEngagement("test", nil); err == nil || !strings.Contains(err.Error(), "give a target URL") {
		t.Fatalf("no engagement: %v", err)
	}
}

func TestChatCommandLinesKeepOnlyBuggysTools(t *testing.T) {
	claude := claudeChatArgs("/x/mcp.json", false)
	if flagValue(t, claude, "--tools") != "" || flagValue(t, claude, "--allowedTools") != "mcp__buggy" ||
		!slices.Contains(claude, "--strict-mcp-config") || slices.Contains(claude, "-p") {
		t.Errorf("claude chat args = %v", claude)
	}
	codex := codexChatArgs("/w", "docker", []string{"compose"}, map[string]string{})
	joined := strings.Join(codex, " ")
	for _, gone := range []string{"exec", "--json", "--ephemeral", "--output-last-message", "--ignore-user-config"} {
		if slices.Contains(codex, gone) {
			t.Errorf("interactive codex must not get %s: %v", gone, codex)
		}
	}
	for _, kept := range []string{"features.shell_tool=false", `web_search="disabled"`, "mcp_servers.buggy.command"} {
		if !strings.Contains(joined, kept) {
			t.Errorf("interactive codex lacks %s", kept)
		}
	}
	if !strings.Contains(codex[len(codex)-1], chatOpening) {
		t.Errorf("the chat opens with the brief: %q", codex[len(codex)-1])
	}
}
