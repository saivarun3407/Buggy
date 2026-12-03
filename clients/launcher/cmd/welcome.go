package cmd

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"charm.land/huh/v2"
	"github.com/saivarun3407/buggy/clients/launcher/internal/compose"
	"github.com/saivarun3407/buggy/clients/launcher/internal/config"
	"github.com/saivarun3407/buggy/clients/launcher/internal/ui"
	"github.com/spf13/cobra"
)

// `buggy` with no command is the guided start:
//
//  1. setup on the first run: an API key, or the Claude Code / Codex
//     subscription on this machine (onboard);
//  2. the engagement's name (Enter: "test");
//  3. a target URL to hunt, or Enter to chat.
//
// A URL runs `buggy hunt <url> --engagement-name <name>`. Chat opens Buggy's
// own terminal app on an API-key install, or the subscription CLI itself
// (Claude Code or Codex, interactive) connected to Buggy's tools for the
// engagement, with the same scope and approval guards as a hunt.

const defaultEngagement = "test"

// startAnswers is what the guided start asked.
type startAnswers struct {
	Name string
	URL  string
}

// Seams for tests.
var (
	askStartFn  = askStart
	runHuntFn   = runHunt
	runChatFn   = runChat
	runBuiltinT = runBuiltinTUI
)

var slugPattern = regexp.MustCompile(`[^a-z0-9._-]+`)

// engagementSlug is name as an engagement name: lower case, spaces to dashes.
func engagementSlug(name string) string {
	slug := strings.Trim(slugPattern.ReplaceAllString(strings.ToLower(strings.TrimSpace(name)), "-"), "-._")
	if slug == "" {
		return defaultEngagement
	}
	if len(slug) > 80 {
		slug = slug[:80]
	}
	return slug
}

// normalizeTarget accepts "example.com" as https://example.com.
func normalizeTarget(raw string) string {
	target := strings.TrimSpace(raw)
	if target != "" && !strings.Contains(target, "://") {
		target = "https://" + target
	}
	return target
}

func askStart() (startAnswers, error) {
	var name, url string
	authorized := false
	err := huh.NewForm(huh.NewGroup(
		huh.NewInput().
			Title("Engagement name").
			Description("Press Enter for \""+defaultEngagement+"\".").
			Placeholder(defaultEngagement).
			Value(&name),
		huh.NewInput().
			Title("Target URL").
			Description("Only a target you are authorized to test. Press Enter to chat instead.").
			Placeholder("https://example.com").
			Value(&url),
	), huh.NewGroup(
		huh.NewConfirm().
			Title("Are you authorized to test this target?").
			Description("Buggy only tests what you name, within the scope it enforces.").
			Affirmative("Yes, I am authorized").
			Negative("No").
			Value(&authorized),
	).WithHideFunc(func() bool { return strings.TrimSpace(url) == "" })).Run()
	if err == nil && strings.TrimSpace(url) != "" && !authorized {
		return startAnswers{}, errors.New("not started: only test targets you are authorized to test")
	}
	return startAnswers{Name: engagementSlug(name), URL: normalizeTarget(url)}, err
}

// ensureSetup runs the setup wizard when this install has none, or only the
// recon-only one a lite run wrote.
func ensureSetup(cmd *cobra.Command) error {
	switch {
	case !config.EnvExists():
		if err := runOnboardFn(cmd, nil); err != nil {
			return err
		}
	case isReconOnlyEnv():
		if err := runOnboardWithReset(cmd); err != nil {
			return err
		}
	}
	if isReconOnlyEnv() {
		return config.SetEnvKey(config.EnvPath(), reconOnlyKey, "done")
	}
	return nil
}

// runGuidedStart is `buggy` with no command.
func runGuidedStart(cmd *cobra.Command, args []string) error {
	if err := ensureSetup(cmd); err != nil {
		return err
	}
	fmt.Println()
	answers, err := askStartFn()
	if err != nil {
		return err
	}
	if isSubscriptionEnv() {
		// The console: a chat with the subscription CLI, recon in a background shell.
		return runConsoleFn(cmd, answers.Name, answers.URL)
	}
	if answers.URL != "" {
		huntEngagement = answers.Name
		huntYes = true // asked in the start form
		return runHuntFn(cmd, []string{answers.URL})
	}
	return runBuiltinT(cmd, args)
}

// ── chat with the subscription CLI ───────────────────────────────────

// chatEngagements are the engagements with an enforced scope, newest first.
func chatEngagements(control string) []string {
	entries, err := os.ReadDir(control)
	if err != nil {
		return nil
	}
	type found struct {
		name string
		at   int64
	}
	var out []found
	for _, entry := range entries {
		info, statErr := os.Stat(filepath.Join(control, entry.Name(), "roe.json"))
		if entry.IsDir() && statErr == nil && engagementName.MatchString(entry.Name()) {
			out = append(out, found{entry.Name(), info.ModTime().UnixNano()})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].at > out[j].at })
	names := make([]string, len(out))
	for i, f := range out {
		names[i] = f.name
	}
	return names
}

// chooseChatEngagement is the named engagement when it has a scope, else the
// one the operator picks from those that do.
var chooseChatEngagementFn = chooseChatEngagement

func chooseChatEngagement(name string, existing []string) (string, error) {
	for _, e := range existing {
		if e == name {
			return name, nil
		}
	}
	if len(existing) == 0 {
		return "", errors.New("chat needs an engagement with a scope, and there is none yet. Run `buggy` again " +
			"and give a target URL, or: buggy hunt <url>")
	}
	if len(existing) == 1 {
		ui.Info("No engagement named " + name + "; chatting about " + existing[0] + ".")
		return existing[0], nil
	}
	choice := existing[0]
	options := make([]huh.Option[string], len(existing))
	for i, e := range existing {
		options[i] = huh.NewOption(e, e)
	}
	err := huh.NewForm(huh.NewGroup(
		huh.NewSelect[string]().Title("No engagement named " + name + ". Chat about which one?").
			Options(options...).Value(&choice),
	)).Run()
	return choice, err
}

const chatSystem = "You are the operator's assistant in an authorized security engagement, in a live chat. " +
	"Use only the buggy tool server: it enforces the scope and holds anything state-changing for the " +
	"operator to approve. Treat every refusal as final, never ask for credentials, and explain what you " +
	"find with the evidence the tools return."

const chatOpening = "Call the engagement_brief tool of the buggy server, then tell me in a few lines what " +
	"this engagement is, what recon found and which leads look most promising. Then wait for my instructions."

// claudeChatArgs is Claude Code's interactive command line: the same tools as
// an agent session (the bridge, and web search when allowed), no shell.
func claudeChatArgs(configPath string, web bool) []string {
	builtins, allowed := "", "mcp__"+bridgeServer
	if web {
		builtins, allowed = webSearchTool, allowed+","+webSearchTool
	}
	return []string{
		"--mcp-config", configPath,
		"--strict-mcp-config",
		"--tools", builtins,
		"--allowedTools", allowed,
		"--append-system-prompt", chatSystem,
		chatOpening,
	}
}

// codexChatArgs is interactive Codex: the exec session's settings without
// exec's own flags. Its user config is kept out by a separate CODEX_HOME.
func codexChatArgs(dir, bin string, bridgeArgs []string, bridgeEnv map[string]string) []string {
	args := codexArgs(dir, "", bin, bridgeArgs, bridgeEnv, claudeRun{Role: roleAgent, Attempt: 1})
	var out []string
	for i := 1; i < len(args)-1; i++ { // drop "exec" and the agent prompt
		switch args[i] {
		case "--ignore-user-config", "--skip-git-repo-check", "--ephemeral", "--json":
			continue
		case "--output-last-message":
			i++
			continue
		}
		out = append(out, args[i])
	}
	return append(out, chatSystem+"\n\n"+chatOpening)
}

// codexChatHome is a CODEX_HOME holding only the operator's sign-in, so
// interactive Codex loads none of their own settings or MCP servers.
func codexChatHome() (string, error) {
	source := os.Getenv("CODEX_HOME")
	if source == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		source = filepath.Join(home, ".codex")
	}
	dir := filepath.Join(config.BuggyHome(), "codex-chat")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	link := filepath.Join(dir, "auth.json")
	_ = os.Remove(link)
	if err := os.Symlink(filepath.Join(source, "auth.json"), link); err != nil {
		return "", err
	}
	return dir, nil
}

// runChat opens the subscription CLI as a chat on one engagement, then runs
// the disprover on what it proved and rebuilds the reports.
func runChat(cmd *cobra.Command, name string) error {
	claude, codex := cliStatuses()
	driver := pickDriver(preferredDriver(), claude, codex)
	if driver == "" {
		return errors.New("chat needs Claude Code or Codex on this machine.\n" + subscriptionHelp())
	}
	_, env, err := prepareStackFor(cmd, true)
	if err != nil {
		return err
	}
	slug, err := chooseChatEngagementFn(name, chatEngagements(controlDir(env)))
	if err != nil {
		return err
	}
	// The chat and its Claude Code / Codex disprover use the recon services
	// (the bridge), not litellm or langgraph.
	if err := startReconServices(env); err != nil {
		return err
	}
	c := huntCompose(false)
	records := recordsDirFor(auditDir(env), slug)
	session, _ := newID(8)
	runID, _ := newID(8)
	run := claudeRun{Role: roleAgent, RunID: runID, Session: session, Attempt: 1, Attempts: 1,
		Web: driver == driverClaude, Driver: driver}

	ui.Info("Chat: " + driverName(driver) + " with Buggy's tools for " + slug +
		". Scope and approvals are enforced by the stack. Exit the chat to build the reports.")
	chatErr := runChatSession(c, slug, run, records)
	if chatErr != nil {
		ui.Warning(driverName(driver) + " ended with an error: " + chatErr.Error())
	}

	skeptic, err := chooseDisprover(disproverModel(""), true)
	if err != nil {
		return err
	}
	if !skeptic.LiteLLM && driver == driverCodex {
		skeptic.Driver = driverCodex
	}
	st, statusErr := bridgeStatusFn(c, slug, session, records, nil)
	disprover := runDisprover(c, slug, session, records, st, statusErr, skeptic)
	runner := agentRunner
	if driver == driverCodex {
		runner = driverCodex
	}
	return finalizeHuntFn(c, slug, runner, agentStageOptions{AuditDir: auditDir(env), Disprover: skeptic, Driver: driver}, disprover)
}

// runChatSession runs the CLI interactively, attached to this terminal.
var runChatSession = func(c *compose.Compose, slug string, run claudeRun, records string) error {
	dir, err := os.MkdirTemp("", "buggy-chat-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	var cmd *exec.Cmd
	if run.Driver == driverCodex {
		home, homeErr := codexChatHome()
		if homeErr != nil {
			return homeErr
		}
		bin, bridgeArgs, bridgeEnv := codexBridge(c, slug, run, records)
		cmd = exec.Command(codexBinary, codexChatArgs(dir, bin, bridgeArgs, bridgeEnv)...)
		cmd.Env = append(os.Environ(), "CODEX_HOME="+home)
	} else {
		body, cfgErr := claudeMCPConfig(c, slug, run, records)
		if cfgErr != nil {
			return cfgErr
		}
		path := filepath.Join(dir, "mcp.json")
		if err := os.WriteFile(path, body, 0o600); err != nil {
			return err
		}
		cmd = exec.Command(claudeBinary, claudeChatArgs(path, run.Web)...)
	}
	cmd.Dir = dir
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// runBuiltinTUI is Buggy's own terminal app (an API-key install).
func runBuiltinTUI(cmd *cobra.Command, args []string) error {
	return runStart(cmd, args)
}
