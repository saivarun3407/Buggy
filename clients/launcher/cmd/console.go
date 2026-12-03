package cmd

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
	"github.com/saivarun3407/buggy/clients/launcher/internal/compose"
	"github.com/saivarun3407/buggy/clients/launcher/internal/config"
	"github.com/saivarun3407/buggy/clients/launcher/internal/ui"
	"github.com/spf13/cobra"
)

// The console is `buggy`'s home screen on a subscription install: a chat with
// Claude Code or Codex (connected to Buggy's tools for one engagement) and,
// under it, the background shells Buggy is running. Recon runs as one of
// them: `buggy hunt <url> --no-agent` in a child process whose output goes to
// a log file. The status line shows each shell; clicking it (or ctrl+o) opens
// that shell's log.

var (
	accent    = lipgloss.Color("#E5484D")
	dimText   = lipgloss.NewStyle().Faint(true)
	markStyle = lipgloss.NewStyle().Foreground(accent).Bold(true)
	userStyle = lipgloss.NewStyle().Bold(true)
	sysStyle  = lipgloss.NewStyle().Faint(true).Italic(true)
	runStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color("#F5A524"))
	doneStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#46A758"))
	failStyle = lipgloss.NewStyle().Foreground(accent)
	inputBox  = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("#6E6E80")).Padding(0, 1)
	logTitle  = lipgloss.NewStyle().Bold(true).Reverse(true).Padding(0, 1)
)

// ── background shells ────────────────────────────────────────────────

type shellState string

const (
	shellRunning shellState = "running"
	shellDone    shellState = "done"
	shellFailed  shellState = "failed"
)

// shell is one background command and its log.
type shell struct {
	Name    string
	Command string
	LogPath string
	State   shellState
	Exit    int
	Started time.Time
	Ended   time.Time
	cmd     *exec.Cmd
}

type shellDoneMsg struct {
	index int
	exit  int
	err   error
}

// startShellFn is indirected so tests start nothing.
var startShellFn = startShell

// startShell runs argv in the background with its output appended to logPath.
// The child gets its own process group, so it keeps running if the console
// is closed; `buggy hunt --resume` picks the engagement up either way.
func startShell(name string, argv []string, logPath string) (*shell, error) {
	if err := os.MkdirAll(filepath.Dir(logPath), 0o755); err != nil {
		return nil, err
	}
	logFile, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return nil, err
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Stdout, cmd.Stderr, cmd.Stdin = logFile, logFile, nil
	detach(cmd)
	if err := cmd.Start(); err != nil {
		logFile.Close()
		return nil, err
	}
	go func() { _ = cmd.Wait(); logFile.Close() }()
	return &shell{Name: name, Command: strings.Join(argv[1:], " "), LogPath: logPath,
		State: shellRunning, Started: time.Now(), cmd: cmd}, nil
}

// waitShell reports when shell i ends.
func waitShell(i int, s *shell) tea.Cmd {
	return func() tea.Msg {
		if s.cmd == nil || s.cmd.Process == nil {
			return nil
		}
		state, err := s.cmd.Process.Wait()
		if err != nil {
			// Wait was already called by the log goroutine; poll for the exit.
			for s.cmd.ProcessState == nil {
				time.Sleep(500 * time.Millisecond)
			}
			state = s.cmd.ProcessState
		}
		return shellDoneMsg{index: i, exit: state.ExitCode()}
	}
}

// tailLog is the last part of a log, one display line per line: progress
// output that rewrote a line with \r keeps its final state.
func tailLog(path string, maxBytes int64) []string {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if info, statErr := f.Stat(); statErr == nil && info.Size() > maxBytes {
		_, _ = f.Seek(info.Size()-maxBytes, io.SeekStart)
	}
	data, _ := io.ReadAll(f)
	var lines []string
	scanner := bufio.NewScanner(bytes.NewReader(data))
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if i := strings.LastIndex(line, "\r"); i >= 0 {
			line = line[i+1:]
		}
		lines = append(lines, line)
	}
	return lines
}

// lastLine is the last non-empty line of a log, without escape codes.
func lastLine(lines []string) string {
	for i := len(lines) - 1; i >= 0; i-- {
		if text := strings.TrimSpace(stripANSI(lines[i])); text != "" {
			return text
		}
	}
	return ""
}

func stripANSI(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '[' {
			j := i + 2
			for j < len(s) && (s[j] < 0x40 || s[j] > 0x7e) {
				j++
			}
			i = j
			continue
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// ── the agent's turns ────────────────────────────────────────────────

type chatLine struct {
	Role string // you, agent, buggy
	Text string
}

type turnMsg struct {
	reply   string
	session string
	err     error
}

// turnRunner sends one message to the subscription CLI and returns its reply
// and the session to resume next time.
type turnRunner func(message, session string) (reply, nextSession string, err error)

// claudeTurnArgs is one headless Claude Code turn with Buggy's tools only.
func claudeTurnArgs(configPath string, web bool, message, session string) []string {
	args := claudeChatArgs(configPath, web)
	args = args[:len(args)-1] // the chat's opening prompt
	args = append(args, "-p", message, "--output-format", "json")
	if session != "" {
		args = append(args, "--resume", session)
	}
	return args
}

// codexTurnArgs is one Codex turn: a new thread, or `exec resume` of one.
func codexTurnArgs(dir, last, bin string, bridgeArgs []string, bridgeEnv map[string]string, message, thread string) []string {
	base := codexArgs(dir, last, bin, bridgeArgs, bridgeEnv, claudeRun{Role: roleAgent, Attempt: 1})
	flags := base[1 : len(base)-1] // without "exec" and the agent prompt
	var kept []string
	for i := 0; i < len(flags); i++ {
		switch flags[i] {
		case "--ephemeral": // a thread must be kept to be resumed
			continue
		case "--cd":
			if thread != "" { // `exec resume` has no --cd; the process runs in dir
				i++
				continue
			}
		}
		kept = append(kept, flags[i])
	}
	if thread == "" {
		return append(append([]string{"exec"}, kept...), chatSystem+"\n\n"+message)
	}
	return append(append([]string{"exec", "resume"}, kept...), thread, message)
}

// codexThread is the thread id `codex exec --json` announces.
func codexThread(out []byte) string {
	scanner := bufio.NewScanner(bytes.NewReader(out))
	scanner.Buffer(make([]byte, 0, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		var event struct {
			Type     string `json:"type"`
			ThreadID string `json:"thread_id"`
		}
		if json.Unmarshal(scanner.Bytes(), &event) == nil && event.Type == "thread.started" {
			return event.ThreadID
		}
	}
	return ""
}

// newTurnRunner builds the runner for driver on engagement slug.
func newTurnRunner(c *compose.Compose, slug, driver, records, workDir string) (turnRunner, error) {
	session, _ := newID(8)
	runID, _ := newID(8)
	run := claudeRun{Role: roleAgent, RunID: runID, Session: session, Attempt: 1, Attempts: 1,
		Web: driver == driverClaude, Driver: driver}
	if driver == driverCodex {
		bin, bridgeArgs, bridgeEnv := codexBridge(c, slug, run, records)
		return func(message, thread string) (string, string, error) {
			last := filepath.Join(workDir, "last-message.txt")
			_ = os.Remove(last)
			cmd := exec.Command(codexBinary, codexTurnArgs(workDir, last, bin, bridgeArgs, bridgeEnv, message, thread)...)
			cmd.Dir = workDir
			var stdout, stderr bytes.Buffer
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			err := cmd.Run()
			if thread == "" {
				thread = codexThread(stdout.Bytes())
			}
			text, _ := os.ReadFile(last)
			if err != nil && len(text) == 0 {
				return "", thread, fmt.Errorf("%w: %s", err, strings.TrimSpace(lastLine(strings.Split(stderr.String(), "\n"))))
			}
			return strings.TrimSpace(string(text)), thread, nil
		}, nil
	}
	body, err := claudeMCPConfig(c, slug, run, records)
	if err != nil {
		return nil, err
	}
	configPath := filepath.Join(workDir, "mcp.json")
	if err := os.WriteFile(configPath, body, 0o600); err != nil {
		return nil, err
	}
	return func(message, session string) (string, string, error) {
		cmd := exec.Command(claudeBinary, claudeTurnArgs(configPath, run.Web, message, session)...)
		cmd.Dir = workDir
		var stdout, stderr bytes.Buffer
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		res, ok := parseClaudeOutput(stdout.Bytes())
		if res.SessionID != "" {
			session = res.SessionID
		}
		if !ok {
			if err == nil {
				err = errors.New("no answer")
			}
			return "", session, fmt.Errorf("%w: %s", err, strings.TrimSpace(lastLine(strings.Split(stderr.String(), "\n"))))
		}
		return strings.TrimSpace(res.Result), session, nil
	}, nil
}

// ── the model ────────────────────────────────────────────────────────

type tickMsg time.Time

type consoleModel struct {
	slug, target, driver string
	scopePath            string
	runTurn              turnRunner
	session              string

	width, height int
	input         textinput.Model
	chat          viewport.Model
	logs          viewport.Model
	spin          spinner.Model
	lines         []chatLine
	shells        []*shell
	showLogs      bool
	logIndex      int
	busy          bool
	quitArmed     bool
	statusY       int
}

func newConsole(slug, target, driver, scopePath string, runTurn turnRunner, shells []*shell) consoleModel {
	in := textinput.New()
	in.Prompt = "› "
	in.Placeholder = "Ask about the target, the recon or a lead…  (/help)"
	in.CharLimit = 4000
	in.Focus()
	m := consoleModel{
		slug: slug, target: target, driver: driver, scopePath: scopePath, runTurn: runTurn,
		input: in, chat: viewport.New(), logs: viewport.New(),
		spin:   spinner.New(spinner.WithSpinner(spinner.MiniDot), spinner.WithStyle(runStyle)),
		shells: shells, width: 100, height: 30,
	}
	intro := "Chatting with " + driverName(driver) + " about " + slug + ", with Buggy's tools only. " +
		"Anything that changes state waits for your approval."
	if len(shells) > 0 {
		intro += " Recon is running in the background: click the status line or press ctrl+o to watch it."
	}
	m.lines = append(m.lines, chatLine{"buggy", intro})
	m.layout()
	return m
}

func (m consoleModel) Init() tea.Cmd {
	cmds := []tea.Cmd{m.spin.Tick, tick()}
	for i, s := range m.shells {
		cmds = append(cmds, waitShell(i, s))
	}
	return tea.Batch(cmds...)
}

func tick() tea.Cmd {
	return tea.Tick(700*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

func (m *consoleModel) layout() {
	inputHeight := 3
	m.input.SetWidth(max(10, m.width-8))
	body := max(3, m.height-inputHeight-2) // status line and hint line
	m.chat.SetWidth(m.width)
	m.chat.SetHeight(body)
	m.logs.SetWidth(m.width)
	m.logs.SetHeight(max(1, body-1)) // the log title
	m.statusY = body
	m.refreshChat()
}

func (m *consoleModel) refreshChat() {
	width := max(20, m.width-2)
	var b strings.Builder
	b.WriteString(m.header())
	for _, line := range m.lines {
		b.WriteString("\n")
		wrap := lipgloss.NewStyle().Width(width)
		switch line.Role {
		case "you":
			b.WriteString(userStyle.Render(wrap.Render("› " + line.Text)))
		case "agent":
			b.WriteString(wrap.Render(line.Text))
		default:
			b.WriteString(sysStyle.Render(wrap.Render(line.Text)))
		}
		b.WriteString("\n")
	}
	if m.busy {
		b.WriteString("\n" + m.spin.View() + " " + dimText.Render(driverName(m.driver)+" is working…"))
	}
	m.chat.SetContent(b.String())
	m.chat.GotoBottom()
}

func (m consoleModel) header() string {
	info := []string{
		lipgloss.NewStyle().Bold(true).Foreground(accent).Render("BUGGY"),
		dimText.Render("authorized web and API testing"),
		"",
		"engagement  " + m.slug,
	}
	if m.target != "" {
		info = append(info, "target      "+m.target)
	}
	info = append(info, "agent       "+driverName(m.driver)+" (your subscription)")
	return lipgloss.JoinHorizontal(lipgloss.Top, markStyle.Render(ui.BugMark), "   ", strings.Join(info, "\n")) + "\n"
}

func (m *consoleModel) refreshLogs() {
	if len(m.shells) == 0 {
		return
	}
	s := m.shells[m.logIndex]
	lines := tailLog(s.LogPath, 256*1024)
	if len(lines) == 0 {
		lines = []string{dimText.Render("(no output yet)")}
	}
	atBottom := m.logs.AtBottom()
	m.logs.SetContent(strings.Join(lines, "\n"))
	if atBottom {
		m.logs.GotoBottom()
	}
}

// statusLine is one entry per background shell: what it is, how long, and
// what it printed last.
func (m consoleModel) statusLine() string {
	if len(m.shells) == 0 {
		return dimText.Render("no background shells")
	}
	var parts []string
	for _, s := range m.shells {
		var mark, state string
		switch s.State {
		case shellRunning:
			mark, state = runStyle.Render(m.spin.View()), "running "+time.Since(s.Started).Round(time.Second).String()
		case shellDone:
			mark, state = doneStyle.Render("✓"), "done in "+s.Ended.Sub(s.Started).Round(time.Second).String()
		default:
			mark, state = failStyle.Render("✗"), fmt.Sprintf("failed (exit %d)", s.Exit)
		}
		entry := mark + " " + s.Name + " " + dimText.Render(state)
		if s.State == shellRunning {
			if last := lastLine(tailLog(s.LogPath, 8*1024)); last != "" {
				entry += dimText.Render(" · " + last)
			}
		}
		parts = append(parts, entry)
	}
	hint := dimText.Render("  ctrl+o logs")
	line := strings.Join(parts, "   ")
	if lipgloss.Width(line)+lipgloss.Width(hint) > m.width {
		line = truncate(stripANSI(line), max(10, m.width-lipgloss.Width(hint)-1))
	}
	return line + hint
}

func truncate(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n-1]) + "…"
}

func (m consoleModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.layout()
		return m, nil
	case tickMsg:
		if m.showLogs {
			m.refreshLogs()
		}
		return m, tick()
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		if m.busy {
			m.refreshChat()
		}
		return m, cmd
	case shellDoneMsg:
		if msg.index < len(m.shells) {
			s := m.shells[msg.index]
			s.Exit, s.Ended = msg.exit, time.Now()
			s.State = shellDone
			text := s.Name + " finished. Ask me what it found; the reports are in ~/.buggy/control/" + m.slug + "/."
			if msg.exit != 0 {
				s.State = shellFailed
				text = fmt.Sprintf("%s ended with exit %d. Press ctrl+o to read its log; `buggy hunt --resume %s` continues it.", s.Name, msg.exit, m.slug)
			}
			m.lines = append(m.lines, chatLine{"buggy", text})
			m.refreshChat()
		}
		return m, nil
	case turnMsg:
		m.busy = false
		if msg.session != "" {
			m.session = msg.session
		}
		if msg.err != nil {
			m.lines = append(m.lines, chatLine{"buggy", driverName(m.driver) + " did not answer: " + msg.err.Error()})
		} else {
			m.lines = append(m.lines, chatLine{"agent", msg.reply})
		}
		m.refreshChat()
		return m, nil
	case tea.MouseClickMsg:
		if msg.Y == m.statusY && len(m.shells) > 0 {
			m.toggleLogs()
		}
		return m, nil
	case tea.KeyPressMsg:
		return m.key(msg)
	}
	var cmd tea.Cmd
	if m.showLogs {
		m.logs, cmd = m.logs.Update(msg)
	} else {
		m.chat, cmd = m.chat.Update(msg)
	}
	return m, cmd
}

func (m *consoleModel) toggleLogs() {
	m.showLogs = !m.showLogs
	if m.showLogs {
		m.refreshLogs()
		m.logs.GotoBottom()
	}
}

func (m consoleModel) key(msg tea.KeyPressMsg) (tea.Model, tea.Cmd) {
	switch msg.String() {
	case "ctrl+c", "ctrl+d":
		if m.quitArmed || !m.anyRunning() {
			return m, tea.Quit
		}
		m.quitArmed = true
		m.lines = append(m.lines, chatLine{"buggy", "Recon is still running. It keeps running in the background if you leave " +
			"(`buggy hunt --resume " + m.slug + "` picks it up). Press ctrl+c again to leave."})
		m.refreshChat()
		return m, nil
	case "ctrl+o":
		if len(m.shells) > 0 {
			m.toggleLogs()
		}
		return m, nil
	case "esc":
		m.showLogs = false
		return m, nil
	case "tab":
		if m.showLogs && len(m.shells) > 1 {
			m.logIndex = (m.logIndex + 1) % len(m.shells)
			m.refreshLogs()
			return m, nil
		}
	case "pgup", "pgdown", "up", "down":
		var cmd tea.Cmd
		if m.showLogs {
			m.logs, cmd = m.logs.Update(msg)
		} else {
			m.chat, cmd = m.chat.Update(msg)
		}
		return m, cmd
	case "enter":
		return m.submit()
	}
	m.quitArmed = false
	var cmd tea.Cmd
	m.input, cmd = m.input.Update(msg)
	return m, cmd
}

func (m consoleModel) anyRunning() bool {
	for _, s := range m.shells {
		if s.State == shellRunning {
			return true
		}
	}
	return false
}

func (m consoleModel) submit() (tea.Model, tea.Cmd) {
	text := strings.TrimSpace(m.input.Value())
	if text == "" {
		return m, nil
	}
	m.input.Reset()
	switch text {
	case "/quit", "/exit":
		return m, tea.Quit
	case "/logs":
		if len(m.shells) > 0 {
			m.toggleLogs()
		}
		return m, nil
	case "/help":
		m.lines = append(m.lines, chatLine{"buggy", "Type to talk to " + driverName(m.driver) + ". ctrl+o or a click on the " +
			"status line: recon logs (tab: next shell, esc: back). /logs, /quit. Approve held requests in another " +
			"terminal: buggy-cli approvals list " + m.slug + "."})
		m.refreshChat()
		return m, nil
	}
	if m.busy {
		m.lines = append(m.lines, chatLine{"buggy", "Still answering the last message; send this again in a moment."})
		m.refreshChat()
		return m, nil
	}
	m.lines = append(m.lines, chatLine{"you", text})
	if _, err := os.Stat(m.scopePath); err != nil {
		m.lines = append(m.lines, chatLine{"buggy", "The engagement's scope is not written yet (recon is starting). Ask again in a moment."})
		m.refreshChat()
		return m, nil
	}
	m.busy = true
	m.refreshChat()
	run, session := m.runTurn, m.session
	return m, func() tea.Msg {
		reply, next, err := run(text, session)
		return turnMsg{reply: reply, session: next, err: err}
	}
}

func (m consoleModel) View() tea.View {
	var body string
	if m.showLogs && len(m.shells) > 0 {
		s := m.shells[m.logIndex]
		title := logTitle.Render(fmt.Sprintf("shell: %s — %s", s.Name, s.LogPath)) + dimText.Render("  esc back · tab next shell · ↑↓ scroll")
		body = title + "\n" + m.logs.View()
	} else {
		body = m.chat.View()
	}
	content := lipgloss.JoinVertical(lipgloss.Left,
		body,
		m.statusLine(),
		inputBox.Width(max(10, m.width-2)).Render(m.input.View()),
		dimText.Render("  enter send · ctrl+o recon logs · /help · ctrl+c quit"),
	)
	v := tea.NewView(content)
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	return v
}

// ── starting it ──────────────────────────────────────────────────────

// runConsoleFn is indirected so tests can see the console was chosen.
var runConsoleFn = runConsole

// runConsole opens the console on engagement name. With a target, recon on it
// starts first, as a background shell.
func runConsole(cmd *cobra.Command, name, target string) error {
	claude, codex := cliStatuses()
	driver := pickDriver(preferredDriver(), claude, codex)
	if driver == "" {
		return errors.New("the console needs Claude Code or Codex on this machine.\n" + subscriptionHelp())
	}
	_, env, err := prepareStackFor(cmd, true)
	if err != nil {
		return err
	}
	slug := name
	var shells []*shell
	if target != "" {
		self, exeErr := os.Executable()
		if exeErr != nil {
			return exeErr
		}
		logPath := filepath.Join(config.BuggyHome(), "logs", slug+"-recon-"+time.Now().Format("20060102-150405")+".log")
		argv := []string{self, "hunt", target, "--engagement-name", slug, "--yes", "--no-agent"}
		s, startErr := startShellFn("recon", argv, logPath)
		if startErr != nil {
			return fmt.Errorf("start recon: %w", startErr)
		}
		shells = append(shells, s)
	} else {
		if slug, err = chooseChatEngagementFn(name, chatEngagements(controlDir(env))); err != nil {
			return err
		}
		// The chat drives Claude Code / Codex over Buggy's tools (the bridge),
		// which use the recon services, not litellm or langgraph.
		if err := startReconServices(env); err != nil {
			return err
		}
	}

	workDir, err := os.MkdirTemp("", "buggy-console-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(workDir)
	runner, err := newTurnRunner(huntCompose(false), slug, driver, recordsDirFor(auditDir(env), slug), workDir)
	if err != nil {
		return err
	}
	model := newConsole(slug, target, driver, filepath.Join(controlDir(env), slug, "roe.json"), runner, shells)
	_, err = tea.NewProgram(model).Run()
	if len(shells) > 0 && shells[0].State == shellRunning {
		fmt.Println("Recon is still running in the background. Log: " + shells[0].LogPath)
		fmt.Println("Open the console again with: buggy   (engagement name: " + slug + ", no URL)")
	}
	return err
}
