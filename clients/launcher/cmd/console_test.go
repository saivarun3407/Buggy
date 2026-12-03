package cmd

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
)

func testConsole(t *testing.T, scope bool, turn turnRunner) (consoleModel, *shell) {
	t.Helper()
	dir := t.TempDir()
	scopePath := filepath.Join(dir, "roe.json")
	if scope {
		if err := os.WriteFile(scopePath, []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	logPath := filepath.Join(dir, "recon.log")
	if err := os.WriteFile(logPath, []byte("starting\nresolving 3 hosts\r50%\r100%\n\x1b[32m✓ crawl done\x1b[0m\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	s := &shell{Name: "recon", LogPath: logPath, State: shellRunning, Started: time.Now()}
	m := newConsole("shop", "https://shop.example", driverClaude, scopePath, turn, []*shell{s})
	next, _ := m.Update(tea.WindowSizeMsg{Width: 100, Height: 30})
	return next.(consoleModel), s
}

func typeAndSend(m consoleModel, text string) (consoleModel, tea.Cmd) {
	m.input.SetValue(text)
	next, cmd := m.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	return next.(consoleModel), cmd
}

func TestConsoleSendsAMessageAndShowsTheReply(t *testing.T) {
	var asked []string
	m, _ := testConsole(t, true, func(message, session string) (string, string, error) {
		asked = append(asked, message+"|"+session)
		return "Recon found 3 hosts.", "s-1", nil
	})
	m, cmd := typeAndSend(m, "what did recon find?")
	if !m.busy || cmd == nil {
		t.Fatal("sending starts a turn")
	}
	next, _ := m.Update(cmd())
	m = next.(consoleModel)
	if m.busy || m.session != "s-1" || m.lines[len(m.lines)-1] != (chatLine{"agent", "Recon found 3 hosts."}) {
		t.Fatalf("after the reply: busy %v session %q last %+v", m.busy, m.session, m.lines[len(m.lines)-1])
	}
	m, cmd = typeAndSend(m, "and the leads?")
	m.Update(cmd())
	if !slices.Equal(asked, []string{"what did recon find?|", "and the leads?|s-1"}) {
		t.Fatalf("turns = %v", asked)
	}
}

func TestConsoleWaitsForTheScope(t *testing.T) {
	m, _ := testConsole(t, false, func(string, string) (string, string, error) {
		t.Fatal("no turn before the scope exists")
		return "", "", nil
	})
	m, cmd := typeAndSend(m, "hi")
	if cmd != nil || m.busy || !strings.Contains(m.lines[len(m.lines)-1].Text, "scope is not written yet") {
		t.Fatalf("lines = %+v", m.lines)
	}
}

func TestConsoleReportsAFailedTurn(t *testing.T) {
	m, _ := testConsole(t, true, func(string, string) (string, string, error) { return "", "", errors.New("not signed in") })
	m, cmd := typeAndSend(m, "hi")
	next, _ := m.Update(cmd())
	if last := next.(consoleModel).lines; !strings.Contains(last[len(last)-1].Text, "not signed in") {
		t.Fatalf("lines = %+v", last)
	}
}

func TestConsoleStatusLineAndLogs(t *testing.T) {
	m, s := testConsole(t, true, nil)
	if status := stripANSI(m.statusLine()); !strings.Contains(status, "recon") || !strings.Contains(status, "✓ crawl done") ||
		!strings.Contains(status, "ctrl+o logs") {
		t.Fatalf("status = %q", status)
	}
	// A click on the status line opens the log; esc closes it.
	next, _ := m.Update(tea.MouseClickMsg{X: 3, Y: m.statusY})
	m = next.(consoleModel)
	if !m.showLogs || !strings.Contains(m.logs.View(), "100%") || strings.Contains(m.logs.View(), "50%") {
		t.Fatalf("log view: %v %q", m.showLogs, m.logs.View())
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	m = next.(consoleModel)
	if m.showLogs {
		t.Fatal("esc closes the log")
	}
	next, _ = m.Update(tea.KeyPressMsg{Code: 'o', Mod: tea.ModCtrl})
	if !next.(consoleModel).showLogs {
		t.Fatal("ctrl+o opens the log")
	}
	// The shell ends: the status says so and the chat is told.
	next, _ = next.Update(shellDoneMsg{index: 0, exit: 0})
	m = next.(consoleModel)
	if s.State != shellDone || !strings.Contains(stripANSI(m.statusLine()), "done in") ||
		!strings.Contains(m.lines[len(m.lines)-1].Text, "recon finished") && !strings.Contains(m.lines[len(m.lines)-1].Text, "finished") {
		t.Fatalf("after the shell: %s / %+v", m.statusLine(), m.lines[len(m.lines)-1])
	}
}

func TestConsoleQuitWhileReconRunsAsksTwice(t *testing.T) {
	m, _ := testConsole(t, true, nil)
	next, cmd := m.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl})
	if cmd != nil || !next.(consoleModel).quitArmed {
		t.Fatal("the first ctrl+c only warns while recon runs")
	}
	if _, cmd = next.Update(tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl}); cmd == nil {
		t.Fatal("the second ctrl+c quits")
	}
}

func TestConsoleViewHasTheMarkAndTheInputBar(t *testing.T) {
	m, _ := testConsole(t, true, nil)
	view := stripANSI(m.View().Content)
	for _, want := range []string{"BUGGY", "(_)", "engagement  shop", "enter send", "›"} {
		if !strings.Contains(view, want) {
			t.Errorf("view lacks %q", want)
		}
	}
}

func TestTurnCommandLines(t *testing.T) {
	first := claudeTurnArgs("/w/mcp.json", false, "hello", "")
	if flagValue(t, first, "-p") != "hello" || slices.Contains(first, "--resume") || slices.Contains(first, chatOpening) ||
		flagValue(t, first, "--allowedTools") != "mcp__buggy" {
		t.Errorf("first claude turn = %v", first)
	}
	if flagValue(t, claudeTurnArgs("/w/mcp.json", false, "again", "s-1"), "--resume") != "s-1" {
		t.Error("later turns resume the session")
	}
	codexFirst := codexTurnArgs("/w", "/w/l", "docker", nil, nil, "hello", "")
	if codexFirst[0] != "exec" || slices.Contains(codexFirst, "--ephemeral") || !strings.HasSuffix(codexFirst[len(codexFirst)-1], "hello") {
		t.Errorf("first codex turn = %v", codexFirst)
	}
	codexNext := codexTurnArgs("/w", "/w/l", "docker", nil, nil, "again", "th-1")
	if codexNext[0] != "exec" || codexNext[1] != "resume" || slices.Contains(codexNext, "--cd") ||
		!slices.Equal(codexNext[len(codexNext)-2:], []string{"th-1", "again"}) {
		t.Errorf("codex resume = %v", codexNext)
	}
	if codexThread([]byte("{\"type\":\"thread.started\",\"thread_id\":\"th-9\"}\n")) != "th-9" {
		t.Error("the thread id is read from the events")
	}
}

func TestTailLogKeepsTheLastStateOfARewrittenLine(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.log")
	_ = os.WriteFile(path, []byte("a\nprogress 1\rprogress 2\n"), 0o600)
	if got := tailLog(path, 1024); !slices.Equal(got, []string{"a", "progress 2"}) {
		t.Fatalf("tailLog = %v", got)
	}
}
