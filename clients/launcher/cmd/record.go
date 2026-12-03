package cmd

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"github.com/saivarun3407/buggy/clients/launcher/internal/compose"
	"github.com/saivarun3407/buggy/clients/launcher/internal/config"
	"github.com/spf13/cobra"
)

// proxyProfile is the compose profile of the browsing proxy service.
const proxyProfile = "proxy"

var recordPort int

var recordCmd = &cobra.Command{
	Use:   "record ENGAGEMENT",
	Short: "Browse an engagement's targets through Buggy's proxy (any browser, any driver)",
	Long: `Start the browsing proxy on 127.0.0.1:8899 for one engagement.

Point a browser at it (you, Claude in Chrome or Playwright). Every request goes
through the capture gateway: off-scope hosts are refused, the rate limit
applies, anything that changes state waits for your approval
(buggy-cli approvals allow ...), and every exchange is recorded.

What you browse is written, without credentials, to ~/.buggy/browsed. Run
` + "`buggy hunt --resume ENGAGEMENT`" + ` afterwards: recon reads it and the probes test it.

Ctrl-C stops the proxy.`,
	Args: cobra.ExactArgs(1),
	RunE: runRecord,
}

func init() {
	recordCmd.Flags().IntVar(&recordPort, "port", 8899, "Port on 127.0.0.1 the browser connects to")
	rootCmd.AddCommand(recordCmd)
}

// recordArgs is the compose argv: `run --rm --service-ports capture-proxy <slug>`.
func recordArgs(c *compose.Compose, slug string) []string {
	args := c.RunArgs([]string{proxyProfile}, "capture-proxy", nil, slug)
	out := make([]string, 0, len(args)+1)
	for i, arg := range args {
		out = append(out, arg)
		if arg == "--rm" && i > 0 && args[i-1] == "run" {
			out = append(out, "--service-ports")
		}
	}
	return out
}

func runRecord(cmd *cobra.Command, args []string) error {
	slug := args[0]
	if !engagementName.MatchString(slug) {
		return fmt.Errorf("%q is not an engagement name", slug)
	}
	_, env, err := prepareStackFor(cmd, true)
	if err != nil {
		return err
	}
	if _, statErr := os.Stat(filepath.Join(controlDir(env), slug, "roe.json")); statErr != nil {
		return fmt.Errorf("no engagement %q here: run `buggy hunt <target>` first (it maps the target and enforces the scope)", slug)
	}
	// Created here so Docker does not create it root-owned.
	_ = os.MkdirAll(filepath.Join(config.BuggyHome(), "browsed"), 0o755)

	c := compose.New()
	run := exec.Command(c.Runtime.Bin, recordArgs(c, slug)...)
	run.Env = append(c.Env(), fmt.Sprintf("BUGGY_PROXY_PORT=%d", recordPort))
	run.Stdin = os.Stdin
	run.Stdout = os.Stdout
	run.Stderr = os.Stderr
	if err := run.Run(); err != nil {
		return fmt.Errorf("browsing proxy: %w", err)
	}
	return nil
}
