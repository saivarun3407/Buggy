package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/saivarun3407/buggy/clients/launcher/internal/compose"
)

// Codex runs the agent stage the way Claude Code does: one MCP server, the
// bridge, for one engagement, and nothing else. `--ignore-user-config` keeps
// the operator's own Codex settings and MCP servers out (sign-in still comes
// from their CODEX_HOME); the built-in shell, browser, computer-use, apps,
// plugins and image tools are switched off, web search is disabled, and the
// sandbox is read-only. Feature switches use `-c features.<name>=false`, which
// a Codex version without that feature ignores instead of refusing to start.

// codexDisabledFeatures are the Codex built-ins the agent stage never needs.
var codexDisabledFeatures = []string{
	"shell_tool", "unified_exec", "apps", "browser_use", "browser_use_external",
	"computer_use", "in_app_browser", "image_generation", "plugins", "remote_plugin",
	"view_image",
}

// tomlString quotes s as a TOML basic string.
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			b.WriteByte('\\')
			b.WriteRune(r)
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\u%04X`, r)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}

func tomlArray(items []string) string {
	quoted := make([]string, len(items))
	for i, item := range items {
		quoted[i] = tomlString(item)
	}
	return "[" + strings.Join(quoted, ", ") + "]"
}

func tomlTable(values map[string]string) string {
	keys := make([]string, 0, len(values))
	for k := range values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = tomlString(k) + " = " + tomlString(values[k])
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// codexBridge is the bridge's command, arguments and environment for this run
// (the same one-off operator container Claude Code gets).
func codexBridge(c *compose.Compose, slug string, run claudeRun, recordsDir string) (string, []string, map[string]string) {
	bridge := []string{"python", "-m", "buggy.agent_bridge", "--engagement", slug}
	if run.Role == roleSkeptic {
		bridge = append(bridge, "--role", roleSkeptic)
	}
	args := bridgeRunArgs(c, run.bridgeEnv(), recordsDir, bridge...)
	env := map[string]string{}
	for _, pair := range c.Env() {
		if name, value, ok := strings.Cut(pair, "="); ok && bridgeEnvName(name) {
			env[name] = value
		}
	}
	bin := c.Runtime.Bin
	if bin == "" {
		bin = "docker"
	}
	return bin, args, env
}

// codexArgs is the `codex exec` command line for one session.
func codexArgs(dir, lastMessage, bin string, bridgeArgs []string, bridgeEnv map[string]string, run claudeRun) []string {
	prompt, system := claudePrompt, claudeSystem
	switch {
	case run.Role == roleSkeptic:
		prompt, system = skepticPrompt, skepticSystem
	case run.Attempt > 1:
		prompt = claudeContinuePrompt
	}
	args := []string{
		"exec",
		"--ignore-user-config",
		"--skip-git-repo-check",
		"--ephemeral",
		"--json",
		"--output-last-message", lastMessage,
		"--cd", dir,
		"-c", `approval_policy="never"`,
		"-c", `sandbox_mode="read-only"`,
		"-c", `web_search="disabled"`,
		"-c", "mcp_servers." + bridgeServer + ".command=" + tomlString(bin),
		"-c", "mcp_servers." + bridgeServer + ".args=" + tomlArray(bridgeArgs),
		"-c", "mcp_servers." + bridgeServer + ".env=" + tomlTable(bridgeEnv),
		// The bridge starts a container: give it time to come up and to answer.
		"-c", "mcp_servers." + bridgeServer + ".startup_timeout_sec=180",
		"-c", "mcp_servers." + bridgeServer + ".tool_timeout_sec=900",
	}
	for _, feature := range codexDisabledFeatures {
		args = append(args, "-c", "features."+feature+"=false")
	}
	if run.Role == roleSkeptic && run.Model != "" {
		args = append(args, "--model", run.Model)
	}
	return append(args, system+"\n\n"+prompt)
}

// parseCodexEvents reads `codex exec --json` output: the token usage of every
// completed turn, summed.
func parseCodexEvents(out []byte) (*claudeUsage, bool) {
	var in, cached, outTokens int64
	seen := false
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		var event struct {
			Type  string `json:"type"`
			Usage *struct {
				InputTokens       int64 `json:"input_tokens"`
				CachedInputTokens int64 `json:"cached_input_tokens"`
				OutputTokens      int64 `json:"output_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(scanner.Bytes(), &event) != nil || event.Usage == nil {
			continue
		}
		seen = true
		in += event.Usage.InputTokens - event.Usage.CachedInputTokens
		cached += event.Usage.CachedInputTokens
		outTokens += event.Usage.OutputTokens
	}
	if !seen {
		return nil, false
	}
	if in < 0 {
		in = 0
	}
	return &claudeUsage{InputTokens: &in, CacheReadInputTokens: &cached, OutputTokens: &outTokens}, true
}

// runCodex runs one Codex session of the agent stage.
func runCodex(c *compose.Compose, slug string, run claudeRun, recordsDir string) (claudeResult, error) {
	dir, err := os.MkdirTemp("", "buggy-agent-")
	if err != nil {
		return claudeResult{}, err
	}
	defer os.RemoveAll(dir)
	work := filepath.Join(dir, "work") // an empty folder: no project files apply
	if err := os.Mkdir(work, 0o700); err != nil {
		return claudeResult{}, err
	}
	last := filepath.Join(dir, "last-message.txt")
	bin, bridgeArgs, bridgeEnv := codexBridge(c, slug, run, recordsDir)
	cmd := exec.Command(codexBinary, codexArgs(work, last, bin, bridgeArgs, bridgeEnv, run)...)
	cmd.Dir = work
	cmd.Stdin = nil
	cmd.Stderr = os.Stderr
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	started := time.Now()
	runErr := cmd.Run()
	res := claudeResult{Type: "result", Wall: time.Since(started)}
	if usage, ok := parseCodexEvents(stdout.Bytes()); ok {
		res.Usage = usage
	}
	if text, readErr := os.ReadFile(last); readErr == nil {
		res.Result = strings.TrimSpace(string(text))
	}
	if res.Result != "" {
		fmt.Println(res.Result)
	}
	return res, runErr
}
