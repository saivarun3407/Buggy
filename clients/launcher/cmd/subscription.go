package cmd

import (
	"context"
	"encoding/json"
	"fmt"
	"os/exec"
	"strings"
	"time"

	"github.com/saivarun3407/buggy/clients/launcher/internal/config"
)

// A machine without an API key can still have the agent stage: the operator's
// own Claude Code or Codex, signed in with their subscription, runs it. The
// setup wizard asks first whether there is an API key; without one it records
// the subscription choice here instead of a model provider.
const (
	driverClaude = "claude-code"
	driverCodex  = "codex"
	codexBinary  = "codex"

	// setupSubscription marks a .env whose agent stage runs on a subscription CLI.
	setupSubscription = "subscription"
	// driverEnvKey names the CLI the operator picked (claude-code or codex).
	driverEnvKey = "BUGGY_AGENT_DRIVER"
)

// cliStatus is what this machine has of one agent CLI.
type cliStatus struct {
	Installed bool
	SignedIn  bool
}

func (s cliStatus) String() string {
	switch {
	case s.SignedIn:
		return "installed, signed in"
	case s.Installed:
		return "installed, not signed in"
	}
	return "not installed"
}

// Seams for tests.
var (
	claudeStatusFn = claudeStatus
	codexStatusFn  = codexStatus
)

// statusCommand runs a CLI's sign-in check with a short deadline.
func statusCommand(bin string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Stdin = nil
	return cmd.Output()
}

// claudeStatus asks Claude Code whether it is signed in (`claude auth status`
// prints JSON with loggedIn).
func claudeStatus() cliStatus {
	bin, err := claudeLookPath(claudeBinary)
	if err != nil {
		return cliStatus{}
	}
	out, _ := statusCommand(bin, "auth", "status")
	var status struct {
		LoggedIn bool `json:"loggedIn"`
	}
	signedIn := json.Unmarshal(out, &status) == nil && status.LoggedIn
	return cliStatus{Installed: true, SignedIn: signedIn}
}

// codexStatus asks Codex whether it is signed in (`codex login status` exits 0).
func codexStatus() cliStatus {
	bin, err := claudeLookPath(codexBinary)
	if err != nil {
		return cliStatus{}
	}
	_, runErr := statusCommand(bin, "login", "status")
	return cliStatus{Installed: true, SignedIn: runErr == nil}
}

// pickDriver is the subscription CLI to use: the operator's choice when that
// CLI is installed, else the first signed-in one (Claude Code, then Codex),
// else the first installed one; "" when neither is installed.
func pickDriver(preferred string, claude, codex cliStatus) string {
	switch {
	case preferred == driverClaude && claude.Installed:
		return driverClaude
	case preferred == driverCodex && codex.Installed:
		return driverCodex
	case claude.SignedIn:
		return driverClaude
	case codex.SignedIn:
		return driverCodex
	case claude.Installed:
		return driverClaude
	case codex.Installed:
		return driverCodex
	}
	return ""
}

// driverName is how a driver is called in messages.
func driverName(driver string) string {
	if driver == driverCodex {
		return "Codex"
	}
	return "Claude Code"
}

// isSubscriptionEnv reports whether this install runs its agent stage on a subscription CLI.
func isSubscriptionEnv() bool {
	env, err := config.LoadEnv(config.EnvPath())
	return err == nil && env[reconOnlyKey] == setupSubscription
}

// preferredDriver is the CLI the operator picked at setup, if any.
func preferredDriver() string {
	env, err := config.LoadEnv(config.EnvPath())
	if err != nil {
		return ""
	}
	return env[driverEnvKey]
}

// writeSubscriptionEnv records the subscription choice: a minimal .env when
// there is none, or the two keys set on the existing one (onboard --reset).
func writeSubscriptionEnv(driver string) error {
	if !config.EnvExists() {
		if err := writeReconOnlyEnv(); err != nil {
			return err
		}
	}
	path := config.EnvPath()
	for key, value := range map[string]string{reconOnlyKey: setupSubscription, driverEnvKey: driver} {
		if err := setOrAppendEnvKey(path, key, value); err != nil {
			return fmt.Errorf("update config: %w", err)
		}
	}
	// A subscription .env is otherwise minimal, so the full stack a hunt
	// starts would be refused for missing database/scope credentials. Generate
	// them now (the API-key wizard does this through NewInstallationSecrets).
	env, err := config.LoadEnv(path)
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if _, err := config.EnsureStackSecrets(path, env); err != nil {
		return fmt.Errorf("generate stack secrets: %w", err)
	}
	return nil
}

// setOrAppendEnvKey sets key in the .env at path, adding the line when absent.
func setOrAppendEnvKey(path, key, value string) error {
	env, err := config.LoadEnv(path)
	if err != nil {
		return err
	}
	if _, ok := env[key]; ok {
		return config.SetEnvKey(path, key, value)
	}
	return config.AppendEnvLine(path, key, value)
}

// subscriptionHelp is what to do when no subscription CLI is ready.
func subscriptionHelp() string {
	return strings.Join([]string{
		"Install one and sign in, then run your hunt again:",
		"  Claude Code:  npm install -g @anthropic-ai/claude-code   then: claude   (sign in)",
		"  Codex:        npm install -g @openai/codex               then: codex login",
		"Until then, hunts run recon, the probe sweep and reports without an agent stage.",
	}, "\n")
}

// subscriptionOnlyError is the refusal for a command that needs Buggy's own
// model on an install set up for a subscription CLI.
func subscriptionOnlyError() error {
	return fmt.Errorf("this install uses your %s subscription, not an API key, and this command needs an API key "+
		"(Buggy's own agents). With your subscription use: buggy (asks for a URL or opens a chat), "+
		"buggy hunt <target>, buggy agent <engagement>, buggy record <engagement>. To add an API key: buggy onboard --reset", driverName(preferredDriver()))
}
