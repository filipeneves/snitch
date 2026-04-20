package tui

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"

	"github.com/filipeneves/snitch/src/provider"
	"github.com/filipeneves/snitch/src/provider/sshconfig"
)

// ---------- styles ----------

var (
	titleStyle = lipgloss.NewStyle().
			Bold(true).
			Foreground(lipgloss.Color("#FAFAFA")).
			Background(lipgloss.Color("#7D56F4")).
			Padding(0, 1)

	sourceStyles = map[string]lipgloss.Style{
		"ssh_config": lipgloss.NewStyle().Foreground(lipgloss.Color("#04B575")).Bold(true),
		"bitwarden":  lipgloss.NewStyle().Foreground(lipgloss.Color("#175DDC")).Bold(true),
		"passbolt":   lipgloss.NewStyle().Foreground(lipgloss.Color("#D40101")).Bold(true),
	}

	warningStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("#FFA500"))
	infoStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("#04B575"))
	errorStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color("#D40101")).Bold(true)
	labelStyle   = lipgloss.NewStyle().Bold(true)
)

// ---------- list item ----------

type item struct {
	entry provider.SSHEntry
}

func (i item) Title() string { return i.entry.Name }
func (i item) Description() string {
	user := i.entry.User
	if user == "" {
		user = "~"
	}
	tag := "[" + i.entry.Source + "]"
	if s, ok := sourceStyles[i.entry.Source]; ok {
		tag = s.Render(tag)
	}
	return fmt.Sprintf("%s@%s:%d  %s", user, i.entry.Host, i.entry.Port, tag)
}
func (i item) FilterValue() string {
	return i.entry.Name + " " + i.entry.Host + " " + i.entry.User + " " + i.entry.Source
}

// ---------- model ----------

type model struct {
	list          list.Model
	selected      *provider.SSHEntry
	quitting      bool
	warnings      []string
	sshConfigPath string
	addMode       bool
	inputs        []textinput.Model
	focusIndex    int
	addError      string
	info          string
}

func (m model) Init() tea.Cmd { return nil }

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	if m.addMode {
		return m.updateAddMode(msg)
	}

	switch msg := msg.(type) {
	case tea.KeyMsg:
		if m.list.FilterState() == list.Filtering {
			break
		}
		switch msg.String() {
		case "a":
			if m.sshConfigPath == "" {
				m.info = "Cannot add entry: ssh_config provider is disabled or path is unavailable"
				return m, nil
			}
			m.startAddMode()
			return m, nil
		case "enter":
			if i, ok := m.list.SelectedItem().(item); ok {
				e := i.entry
				m.selected = &e
				m.quitting = true
				return m, tea.Quit
			}
		case "q", "ctrl+c":
			m.quitting = true
			return m, tea.Quit
		}
	case tea.WindowSizeMsg:
		m.list.SetSize(msg.Width, msg.Height)
	}

	var cmd tea.Cmd
	m.list, cmd = m.list.Update(msg)
	return m, cmd
}

func (m model) View() string {
	if m.quitting {
		return ""
	}

	if m.addMode {
		return m.addView()
	}

	view := m.list.View()
	for _, w := range m.warnings {
		view += "\n" + warningStyle.Render("! "+w)
	}
	if m.info != "" {
		view += "\n" + infoStyle.Render(m.info)
	}
	return view
}

// Run displays the TUI and returns the selected entry (nil if the user quit).
func Run(entries []provider.SSHEntry, warnings []string, sshConfigPath, version string) (*provider.SSHEntry, error) {
	items := make([]list.Item, len(entries))
	for i, e := range entries {
		items[i] = item{entry: e}
	}

	delegate := list.NewDefaultDelegate()
	l := list.New(items, delegate, 0, 0)
	l.Title = "🔐 snitch v" + version
	l.Styles.Title = titleStyle
	l.SetFilteringEnabled(true)
	l.SetShowStatusBar(true)
	l.SetStatusBarItemName("entry", "entries")
	l.AdditionalShortHelpKeys = func() []key.Binding {
		return nil
	}
	l.AdditionalFullHelpKeys = func() []key.Binding {
		return nil
	}

	m := model{list: l, warnings: warnings, sshConfigPath: sshConfigPath}

	p := tea.NewProgram(m, tea.WithAltScreen())
	result, err := p.Run()
	if err != nil {
		return nil, err
	}

	// Type-assert safely; returns nil if something unexpected was returned.
	if m, ok := result.(model); ok {
		return m.selected, nil
	}
	return nil, nil
}

func (m *model) startAddMode() {
	m.addMode = true
	m.addError = ""
	m.info = ""
	m.focusIndex = 0
	m.inputs = make([]textinput.Model, 6)

	placeholders := []string{"my-server", "192.168.1.10", "ubuntu", "22", "~/.ssh/id_ed25519", ""}
	prompts := []string{"Alias: ", "HostName: ", "User: ", "Port: ", "IdentityFile: ", "Password: "}

	for i := range m.inputs {
		input := textinput.New()
		input.Prompt = prompts[i]
		input.Placeholder = placeholders[i]
		input.CharLimit = 256
		input.Width = 48
		if i == len(m.inputs)-1 {
			input.EchoMode = textinput.EchoPassword
			input.EchoCharacter = '*'
		}
		m.inputs[i] = input
	}

	m.inputs[0].Focus()
}

func (m model) updateAddMode(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.KeyMsg:
		switch msg.String() {
		case "esc":
			m.addMode = false
			m.addError = ""
			m.info = "Add entry canceled"
			return m, nil
		case "ctrl+s":
			return m.submitAddEntry()
		case "enter":
			if m.focusIndex == len(m.inputs)-1 {
				return m.submitAddEntry()
			}
			m.moveFocus(1)
			return m, nil
		case "tab", "down":
			m.moveFocus(1)
			return m, nil
		case "shift+tab", "up":
			m.moveFocus(-1)
			return m, nil
		}
	}

	cmds := make([]tea.Cmd, len(m.inputs))
	for i := range m.inputs {
		m.inputs[i], cmds[i] = m.inputs[i].Update(msg)
	}
	return m, tea.Batch(cmds...)
}

func (m *model) moveFocus(delta int) {
	m.focusIndex = (m.focusIndex + delta + len(m.inputs)) % len(m.inputs)
	for i := range m.inputs {
		if i == m.focusIndex {
			m.inputs[i].Focus()
		} else {
			m.inputs[i].Blur()
		}
	}
}

func (m model) submitAddEntry() (tea.Model, tea.Cmd) {
	alias := strings.TrimSpace(m.inputs[0].Value())
	host := strings.TrimSpace(m.inputs[1].Value())
	user := strings.TrimSpace(m.inputs[2].Value())
	portRaw := strings.TrimSpace(m.inputs[3].Value())
	identity := strings.TrimSpace(m.inputs[4].Value())
	password := strings.TrimSpace(m.inputs[5].Value())

	if alias == "" || host == "" {
		m.addError = "Alias and HostName are required"
		return m, nil
	}

	port := 22
	if portRaw != "" {
		p, err := strconv.Atoi(portRaw)
		if err != nil || p <= 0 || p > 65535 {
			m.addError = "Port must be a number between 1 and 65535"
			return m, nil
		}
		port = p
	}

	err := sshconfig.AppendHost(m.sshConfigPath, sshconfig.NewHostEntry{
		Alias:        alias,
		HostName:     host,
		User:         user,
		Port:         port,
		IdentityFile: identity,
		Password:     password,
	})
	if err != nil {
		m.addError = fmt.Sprintf("Failed to write ssh config: %v", err)
		return m, nil
	}

	newEntry := provider.SSHEntry{
		Name:     alias,
		Host:     host,
		Port:     port,
		User:     user,
		KeyFile:  identity,
		Password: password,
		Source:   "ssh_config",
	}

	items := append(m.list.Items(), item{entry: newEntry})
	m.list.SetItems(items)
	m.list.Select(len(items) - 1)

	m.addMode = false
	m.addError = ""
	m.info = "Added new SSH config entry: " + alias
	return m, nil
}

func (m model) addView() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render("snitch - Add SSH config entry"))
	b.WriteString("\n\n")
	b.WriteString("Tab/Shift+Tab: next/prev field | Enter: next/save | Ctrl+S: save | Esc: cancel\n\n")

	for i := range m.inputs {
		b.WriteString(m.inputs[i].View())
		b.WriteString("\n")
	}

	b.WriteString("\n")
	b.WriteString(labelStyle.Render("Config file: "))
	b.WriteString(m.sshConfigPath)

	if m.addError != "" {
		b.WriteString("\n\n")
		b.WriteString(errorStyle.Render(m.addError))
	}

	return b.String()
}
