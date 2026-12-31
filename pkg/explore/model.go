package explore

import (
	"cmp"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/praetorian-inc/titus/pkg/store"
	"github.com/praetorian-inc/titus/pkg/types"
)

// focusedPane tracks which pane has keyboard focus.
type focusedPane int

const (
	paneFilters focusedPane = iota
	paneFindings
	paneDetails
)

// overlay tracks which modal overlay is active.
type overlay int

const (
	overlayNone overlay = iota
	overlayHelp
	overlaySource
	overlayComment
	overlayExclude
)

// pagerFinishedMsg is sent when an external pager process exits.
type pagerFinishedMsg struct{ err error }

// clearFlashMsg clears the flash status message after a delay.
type clearFlashMsg struct{}

// Model is the root Bubble Tea model for the explore TUI.
type Model struct {
	data     *exploreData
	filters  filterPane
	findings findingsPane
	details  detailsPane

	focus         focusedPane
	activeOverlay overlay
	showFilters   bool

	// Help state
	helpContent string
	helpOffset  int

	// Source viewer state
	sourceContent string
	sourceOffset  int

	// Comment input state
	commentInput  string
	commentTarget string // "finding" or "match"
	commentID     string

	// Exclusion filter state
	excludePatterns   []string
	excludeInput      string
	excludeCursor     int
	excludeInListMode bool
	excludeErr        string                   // why the last pattern was refused
	excludeRegexes    map[string]*excludeRegex // compiled "re:" patterns

	// Filter pane width (percentage of terminal width)
	filterWidthPct int

	// Flash message (temporary status)
	flashMsg string

	// Pending clipboard data (written via OSC 52 on next render)
	pendingClipboard string

	width  int
	height int
}

// New creates a new Model by loading data from the given datastore path.
func New(datastorePath string) (Model, error) {
	return newModel(datastorePath, Options{})
}

func newModel(datastorePath string, opts Options) (Model, error) {
	data, err := loadData(datastorePath)
	if err != nil {
		return Model{}, err
	}
	data.findings = filterSince(data.findings, opts.Since)

	facets := buildFacets(data.findings)

	m := Model{
		data:           data,
		filters:        newFilterPane(facets),
		findings:       newFindingsPane(data.findings),
		details:        newDetailsPane(),
		focus:          paneFindings,
		showFilters:    true,
		filterWidthPct: 30,
	}
	for _, expr := range opts.ExcludeRegexes {
		m.excludePatterns = append(m.excludePatterns, excludeRegexPrefix+expr)
	}
	if len(m.excludePatterns) > 0 {
		m.applyFilters()
	}

	// Set initial focus
	m.findings.focused = true

	// Select first finding
	if f := m.findings.selectedFinding(); f != nil {
		m.details.setFinding(f)
	}

	return m, nil
}

func (m Model) Init() tea.Cmd {
	return tea.SetWindowTitle("titus explore")
}

func (m Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	// Clear pending clipboard after one render cycle
	m.pendingClipboard = ""
	// View sizes only its own copy of the panes; size this one too, so that
	// scrolling and clicks act on the layout the user sees.
	m.updateLayout()

	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width = msg.Width
		m.height = msg.Height
		m.updateLayout()
		return m, nil

	case pagerFinishedMsg:
		// The TUI resumes by itself, but Bubble Tea turned mouse reporting off
		// for the pager and does not turn it back on.
		return m, tea.EnableMouseCellMotion

	case clearFlashMsg:
		m.flashMsg = ""
		return m, nil

	case tea.MouseMsg:
		if m.activeOverlay != overlayNone {
			return m, nil
		}
		// Handle scroll wheel
		if msg.Button == tea.MouseButtonWheelUp || msg.Button == tea.MouseButtonWheelDown {
			m.handleMouseScroll(msg.X, msg.Y, msg.Button == tea.MouseButtonWheelUp)
			return m, nil
		}
		if msg.Action == tea.MouseActionPress && msg.Button == tea.MouseButtonRight {
			cmd := m.handleRightClick(msg.X, msg.Y)
			return m, cmd
		}
		if msg.Action != tea.MouseActionPress || msg.Button != tea.MouseButtonLeft {
			return m, nil
		}
		m.handleMouseClick(msg.X, msg.Y)
		return m, nil

	case tea.KeyMsg:
		// Handle overlays first
		if m.activeOverlay != overlayNone {
			return m.updateOverlay(msg)
		}

		// Global keys (work regardless of focus)
		switch {
		case keyMatches(msg, defaultKeys.ForceQuit):
			return m, tea.Quit
		case keyMatches(msg, defaultKeys.Quit):
			return m, tea.Quit
		case keyMatches(msg, defaultKeys.ToggleHelp):
			m.activeOverlay = overlayHelp
			m.helpOffset = 0
			m.helpContent = renderHelp()
			return m, nil
		case keyMatches(msg, defaultKeys.ToggleFilters):
			m.showFilters = !m.showFilters
			m.updateLayout()
			return m, nil
		case keyMatches(msg, defaultKeys.Exclude):
			m.activeOverlay = overlayExclude
			m.excludeInput = ""
			m.excludeErr = ""
			m.excludeInListMode = false
			m.excludeCursor = 0
			return m, nil
		case keyMatches(msg, defaultKeys.HideRule):
			cmd := m.toggleHiddenCurrent()
			return m, cmd
		case keyMatches(msg, defaultKeys.HideImage):
			cmd := m.hideImage()
			return m, cmd
		case keyMatches(msg, defaultKeys.FilterWider):
			if m.showFilters && m.filterWidthPct < 80 {
				m.filterWidthPct += 5
				m.updateLayout()
			}
			return m, nil
		case keyMatches(msg, defaultKeys.FilterNarrower):
			if m.showFilters && m.filterWidthPct > 10 {
				m.filterWidthPct -= 5
				m.updateLayout()
			}
			return m, nil
		case keyMatches(msg, defaultKeys.FocusFilters):
			m.setFocus(paneFilters)
			return m, nil
		case keyMatches(msg, defaultKeys.FocusFindings):
			m.setFocus(paneFindings)
			return m, nil
		case keyMatches(msg, defaultKeys.FocusDetails):
			m.setFocus(paneDetails)
			return m, nil
		}

		// Annotation keys (findings or details)
		if m.focus == paneFindings || m.focus == paneDetails {
			switch {
			case keyMatches(msg, defaultKeys.Accept):
				m.setAnnotation(store.StatusAccept)
				return m, nil
			case keyMatches(msg, defaultKeys.Reject):
				m.setAnnotation(store.StatusReject)
				return m, nil
			case keyMatches(msg, defaultKeys.AcceptNext):
				m.setAnnotation(store.StatusAccept)
				m.moveNext()
				return m, nil
			case keyMatches(msg, defaultKeys.RejectNext):
				m.setAnnotation(store.StatusReject)
				m.moveNext()
				return m, nil
			case keyMatches(msg, defaultKeys.Comment):
				m.startComment()
				return m, nil
			case keyMatches(msg, defaultKeys.OpenSource):
				cmd := m.openSource()
				return m, cmd
			case keyMatches(msg, defaultKeys.ToggleSections):
				m.details.toggleAll()
				return m, nil
			case keyMatches(msg, defaultKeys.CopySecret):
				cmd := m.copySecretToClipboard()
				return m, cmd
			}
		}

		// Delegate to focused pane
		switch m.focus {
		case paneFilters:
			var cmd tea.Cmd
			m.filters, cmd = m.filters.Update(msg)
			m.applyFilters()
			return m, cmd
		case paneFindings:
			// Compare findings, not cursor indexes: a re-sort can move a
			// different finding under an unchanged cursor.
			prev := m.findings.selectedFinding()
			var cmd tea.Cmd
			m.findings, cmd = m.findings.Update(msg)
			if f := m.findings.selectedFinding(); f != nil && f != prev {
				m.details.setFinding(f)
			}
			return m, cmd
		case paneDetails:
			var cmd tea.Cmd
			m.details, cmd = m.details.Update(msg)
			return m, cmd
		}
	}

	return m, nil
}

func (m *Model) updateOverlay(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	switch m.activeOverlay {
	case overlayHelp:
		switch {
		case keyMatches(msg, defaultKeys.Quit),
			keyMatches(msg, defaultKeys.ForceQuit),
			keyMatches(msg, defaultKeys.ToggleHelp),
			keyMatches(msg, defaultKeys.Escape):
			m.activeOverlay = overlayNone
		case keyMatches(msg, defaultKeys.Down):
			m.helpOffset++
		case keyMatches(msg, defaultKeys.Up):
			if m.helpOffset > 0 {
				m.helpOffset--
			}
		case keyMatches(msg, defaultKeys.PageDown):
			m.helpOffset += m.height / 2
		case keyMatches(msg, defaultKeys.PageUp):
			m.helpOffset = max(0, m.helpOffset-m.height/2)
		}
	case overlaySource:
		switch {
		case keyMatches(msg, defaultKeys.Quit),
			keyMatches(msg, defaultKeys.ForceQuit),
			keyMatches(msg, defaultKeys.OpenSource):
			m.activeOverlay = overlayNone
		case keyMatches(msg, defaultKeys.Down):
			m.sourceOffset++
		case keyMatches(msg, defaultKeys.Up):
			if m.sourceOffset > 0 {
				m.sourceOffset--
			}
		case keyMatches(msg, defaultKeys.PageDown):
			m.sourceOffset += m.height / 2
		case keyMatches(msg, defaultKeys.PageUp):
			m.sourceOffset = max(0, m.sourceOffset-m.height/2)
		}
	case overlayComment:
		switch msg.String() {
		case "enter":
			m.saveComment()
			m.activeOverlay = overlayNone
		case "esc", "ctrl+c":
			m.activeOverlay = overlayNone
		case "backspace":
			if len(m.commentInput) > 0 {
				m.commentInput = m.commentInput[:len(m.commentInput)-1]
			}
		default:
			if len(msg.String()) == 1 || msg.String() == " " {
				m.commentInput += msg.String()
			}
		}
	case overlayExclude:
		m.excludeErr = ""
		if !m.excludeInListMode {
			switch msg.String() {
			case "enter":
				pattern := strings.TrimSpace(m.excludeInput)
				if err := checkExcludePattern(pattern); err != nil {
					m.excludeErr = err.Error()
				} else if pattern != "" {
					m.excludePatterns = append(m.excludePatterns, pattern)
					m.excludeInput = ""
				}
			case "tab":
				if len(m.excludePatterns) > 0 {
					m.excludeInListMode = true
					m.excludeCursor = 0
				}
			case "esc", "ctrl+c":
				m.activeOverlay = overlayNone
				m.applyFilters()
			case "backspace":
				if len(m.excludeInput) > 0 {
					m.excludeInput = m.excludeInput[:len(m.excludeInput)-1]
				}
			default:
				// One message holds several runes when text is pasted.
				if (msg.Type == tea.KeyRunes || msg.Type == tea.KeySpace) && !msg.Alt {
					m.excludeInput += string(msg.Runes)
				}
			}
		} else {
			switch msg.String() {
			case "j", "down":
				if m.excludeCursor < len(m.excludePatterns)-1 {
					m.excludeCursor++
				}
			case "k", "up":
				if m.excludeCursor > 0 {
					m.excludeCursor--
				}
			case "x", "d", "backspace":
				if m.excludeCursor < len(m.excludePatterns) {
					m.excludePatterns = append(m.excludePatterns[:m.excludeCursor], m.excludePatterns[m.excludeCursor+1:]...)
					if m.excludeCursor >= len(m.excludePatterns) {
						m.excludeCursor = max(0, len(m.excludePatterns)-1)
					}
					if len(m.excludePatterns) == 0 {
						m.excludeInListMode = false
					}
				}
			case "tab":
				m.excludeInListMode = false
			case "esc", "ctrl+c":
				m.activeOverlay = overlayNone
				m.applyFilters()
			}
		}
	}
	return m, nil
}

func (m Model) View() string {
	if m.width == 0 || m.height == 0 {
		return "Loading..."
	}

	// Render overlays
	if m.activeOverlay != overlayNone {
		return m.renderOverlay()
	}

	// Status bar (bottom)
	statusBar := m.renderStatusBar()

	m.updateLayout()
	mainContent := lipgloss.JoinVertical(lipgloss.Left, m.findings.View(), m.details.View())
	if m.showFilters {
		mainContent = lipgloss.JoinHorizontal(lipgloss.Top, m.filters.View(), mainContent)
	}

	result := lipgloss.JoinVertical(lipgloss.Left, mainContent, statusBar)

	// Emit OSC 52 clipboard sequence if pending (terminal intercepts, not visible)
	if m.pendingClipboard != "" {
		result += ansi.SetSystemClipboard(m.pendingClipboard)
	}

	return result
}

func (m *Model) renderStatusBar() string {
	var left string
	if m.flashMsg != "" {
		left = statusBarStyle.Render(" " + m.flashMsg)
	} else {
		exclusionInfo := ""
		if n := len(m.filters.facets.excludedValues(facetRuleName)); n > 0 {
			exclusionInfo = fmt.Sprintf(" | %d rule(s) hidden", n)
		}
		if n := len(m.filters.facets.excludedValues(facetImage)); n > 0 {
			exclusionInfo += fmt.Sprintf(" | %d image(s) hidden", n)
		}
		if len(m.excludePatterns) > 0 {
			exclusionInfo += fmt.Sprintf(" | %d exclusion(s)", len(m.excludePatterns))
		}
		left = statusBarStyle.Render(fmt.Sprintf(" %d findings | %d filtered%s",
			len(m.data.findings), len(m.findings.rows), exclusionInfo))
	}

	right := fmt.Sprintf("%s:%s  %s:%s  %s:%s  %s:%s  %s:%s  %s:%s  %s:%s  %s:%s  %s:%s  %s:%s  %s:%s  %s:%s  %s:%s",
		helpKeyStyle.Render("j/k"), helpDescStyle.Render("nav"),
		helpKeyStyle.Render("f/d"), helpDescStyle.Render("focus"),
		helpKeyStyle.Render("a/r"), helpDescStyle.Render("accept/reject"),
		helpKeyStyle.Render("c"), helpDescStyle.Render("comment"),
		helpKeyStyle.Render("y"), helpDescStyle.Render("copy"),
		helpKeyStyle.Render("s"), helpDescStyle.Render("sort"),
		helpKeyStyle.Render("o"), helpDescStyle.Render("source"),
		helpKeyStyle.Render("F7"), helpDescStyle.Render("filters"),
		helpKeyStyle.Render("-"), helpDescStyle.Render("hide rule"),
		helpKeyStyle.Render("i"), helpDescStyle.Render("hide image"),
		helpKeyStyle.Render("/"), helpDescStyle.Render("exclude"),
		helpKeyStyle.Render("[/]"), helpDescStyle.Render("resize"),
		helpKeyStyle.Render("?"), helpDescStyle.Render("help"),
	)

	// Keep at least a 2-cell gap between the sections. When the bar is too
	// narrow, truncate the help text so the bar never exceeds the width.
	const minGap = 2
	right = ansi.Truncate(right, max(0, m.width-lipgloss.Width(left)-minGap), "…")
	gap := max(minGap, m.width-lipgloss.Width(left)-lipgloss.Width(right))

	bar := left + strings.Repeat(" ", gap) + right
	if m.width > 0 {
		// The left section alone can be wider than a tiny terminal.
		bar = ansi.Truncate(bar, m.width, "")
	}
	return bar
}

func (m *Model) renderOverlay() string {
	overlayWidth := m.width * 80 / 100
	overlayHeight := m.height * 80 / 100

	var content string
	var title string

	switch m.activeOverlay {
	case overlayHelp:
		title = " Help (q to close) "
		content = m.renderHelpContent(overlayWidth-6, overlayHeight-4)
	case overlaySource:
		title = " Source (q to close) "
		content = m.renderSourceContent(overlayWidth-6, overlayHeight-4)
	case overlayComment:
		title = " Comment (enter to save, esc to cancel) "
		overlayWidth = min(60, m.width-4)
		overlayHeight = 5
		content = fmt.Sprintf("\n  > %s_\n", types.SanitizeDisplay(m.commentInput))
	case overlayExclude:
		title = " Exclude Patterns (esc to close) "
		overlayWidth = min(70, m.width-4)
		overlayHeight = min(20, max(8, len(m.excludePatterns)+8))
		content = m.renderExcludeContent()
	}

	box := modalStyle.
		Width(overlayWidth - 4).
		Height(overlayHeight - 2).
		Render(content)

	titleRendered := titleStyle.Render(title)

	overlayView := lipgloss.JoinVertical(lipgloss.Left, titleRendered, box)

	// Center on screen
	hPad := (m.width - lipgloss.Width(overlayView)) / 2
	vPad := (m.height - lipgloss.Height(overlayView)) / 2

	return strings.Repeat("\n", max(0, vPad)) +
		lipgloss.NewStyle().PaddingLeft(max(0, hPad)).Render(overlayView)
}

func (m *Model) renderHelpContent(width, height int) string {
	lines := strings.Split(m.helpContent, "\n")
	if m.helpOffset >= len(lines) {
		m.helpOffset = max(0, len(lines)-1)
	}
	end := min(m.helpOffset+height, len(lines))
	visible := lines[m.helpOffset:end]
	return strings.Join(visible, "\n")
}

func (m *Model) renderSourceContent(width, height int) string {
	if m.sourceContent == "" {
		return "  No source available"
	}
	lines := strings.Split(m.sourceContent, "\n")
	if m.sourceOffset >= len(lines) {
		m.sourceOffset = max(0, len(lines)-1)
	}
	end := min(m.sourceOffset+height, len(lines))
	visible := lines[m.sourceOffset:end]
	return strings.Join(visible, "\n")
}

func (m *Model) renderExcludeContent() string {
	var sb strings.Builder
	sb.WriteString("\n  Enter part of a repo path or image name (case-sensitive),\n  or re:REGEX to match the found text, e.g. re:sha512-\n")

	if !m.excludeInListMode {
		fmt.Fprintf(&sb, "  > %s_\n", types.SanitizeDisplay(m.excludeInput))
	} else {
		fmt.Fprintf(&sb, "    %s\n", types.SanitizeDisplay(m.excludeInput))
	}

	if m.excludeErr != "" {
		fmt.Fprintf(&sb, "  %s\n", rejectStyle.Render(types.SanitizeDisplay(m.excludeErr)))
	}

	if len(m.excludePatterns) > 0 {
		sb.WriteString("\n  Active patterns (tab to switch, x to delete):\n")
		for i, p := range m.excludePatterns {
			// Patterns stay raw for matching; only their display is escaped.
			p = types.SanitizeDisplay(p)
			if m.excludeInListMode && i == m.excludeCursor {
				fmt.Fprintf(&sb, "  > %s\n", rejectStyle.Render(p))
			} else {
				fmt.Fprintf(&sb, "    %s\n", p)
			}
		}
	}

	sb.WriteString("\n  enter:add  tab:switch  x:delete  esc:close")
	return sb.String()
}

func (m *Model) setFocus(p focusedPane) {
	m.filters.focused = p == paneFilters
	m.findings.focused = p == paneFindings
	m.details.focused = p == paneDetails
	m.focus = p
}

func (m *Model) handleMouseClick(x, y int) {
	contentHeight := m.height - 2

	if m.showFilters {
		filtersWidth := m.width * m.filterWidthPct / 100
		findingsHeight := contentHeight * 40 / 100

		if x < filtersWidth && y < contentHeight {
			// Clicked in filters pane
			m.setFocus(paneFilters)
			row := y - 2 // title + border top
			if row >= 0 {
				idx := row + m.filters.offset
				if idx >= 0 && idx < len(m.filters.items) {
					m.filters.cursor = idx
					m.filters.toggleCurrent()
					m.applyFilters()
				}
			}
		} else if x >= filtersWidth && y < findingsHeight {
			// Clicked in findings pane
			m.setFocus(paneFindings)
			row := y - 4 // title + border top + header + separator
			if row >= 0 {
				idx := row + m.findings.offset
				if idx >= 0 && idx < len(m.findings.rows) {
					m.findings.cursor = idx
					if f := m.findings.selectedFinding(); f != nil {
						m.details.setFinding(f)
					}
				}
			}
		} else if x >= filtersWidth && y >= findingsHeight {
			// Clicked in details pane
			m.setFocus(paneDetails)
			m.details.clickRow(y - findingsHeight - 2) // title + border top
		}
	} else {
		findingsHeight := contentHeight * 40 / 100

		if y < findingsHeight {
			// Clicked in findings pane
			m.setFocus(paneFindings)
			row := y - 4
			if row >= 0 {
				idx := row + m.findings.offset
				if idx >= 0 && idx < len(m.findings.rows) {
					m.findings.cursor = idx
					if f := m.findings.selectedFinding(); f != nil {
						m.details.setFinding(f)
					}
				}
			}
		} else {
			// Clicked in details pane
			m.setFocus(paneDetails)
			m.details.clickRow(y - findingsHeight - 2)
		}
	}
}

func (m *Model) handleMouseScroll(x, y int, up bool) {
	scrollLines := 3
	contentHeight := m.height - 2

	// Determine which pane the mouse is over
	pane := m.hitTestPane(x, y, contentHeight)

	switch pane {
	case paneFilters:
		for range scrollLines {
			if up {
				if m.filters.cursor > 0 {
					m.filters.cursor--
				}
			} else {
				if m.filters.cursor < len(m.filters.items)-1 {
					m.filters.cursor++
				}
			}
		}
		m.filters.ensureVisible()

	case paneFindings:
		prevCursor := m.findings.cursor
		for range scrollLines {
			if up {
				if m.findings.cursor > 0 {
					m.findings.cursor--
				}
			} else {
				if m.findings.cursor < len(m.findings.rows)-1 {
					m.findings.cursor++
				}
			}
		}
		m.findings.ensureVisible()
		if m.findings.cursor != prevCursor {
			if f := m.findings.selectedFinding(); f != nil {
				m.details.setFinding(f)
			}
		}

	case paneDetails:
		// Clamp the same way as the keyboard Up/Down keys, so a stale offset
		// past the end never needs extra scrolls to take effect.
		maxOff := m.details.maxOffset()
		for range scrollLines {
			if up {
				m.details.offset = max(0, min(m.details.offset, maxOff)-1)
			} else {
				m.details.offset = min(m.details.offset+1, maxOff)
			}
		}
	}
}

// hitTestPane determines which pane the given coordinates fall in.
func (m *Model) hitTestPane(x, y, contentHeight int) focusedPane {
	if m.showFilters {
		filtersWidth := m.width * m.filterWidthPct / 100
		findingsHeight := contentHeight * 40 / 100
		if x < filtersWidth {
			return paneFilters
		} else if y < findingsHeight {
			return paneFindings
		}
		return paneDetails
	}
	findingsHeight := contentHeight * 40 / 100
	if y < findingsHeight {
		return paneFindings
	}
	return paneDetails
}

func (m *Model) applyFilters() {
	// The Repository and Image facets narrow locations as well as findings. The
	// findings pane takes the filter before its rows are set; the details
	// pane accepts it in either order with setFinding.
	lf := m.filters.facets.locationFilter()
	m.findings.setRepoFilter(lf)
	m.details.setRepoFilter(lf)

	shown := m.shownByFacets()
	var filtered, counted []*findingRow
	for _, f := range m.data.findings {
		if m.matchesExclusion(f) {
			continue
		}
		counted = append(counted, f)
		if shown(f) {
			filtered = append(filtered, f)
		}
	}
	m.findings.setFilteredRows(filtered)
	m.filters.facets.updateCounts(counted)

	if f := m.findings.selectedFinding(); f != nil {
		m.details.setFinding(f)
	} else {
		m.details.setFinding(nil)
	}
}

// shownByFacets returns facetState.matchesFinding with the filter state read
// once, for testing many findings.
func (m *Model) shownByFacets() func(*findingRow) bool {
	fs := m.filters.facets
	sels, rules, lf := fs.selections(), fs.excludedValues(facetRuleName), fs.locationFilter()
	return func(f *findingRow) bool {
		return matchesSelections(f, sels) && !rules[f.RuleName] && !lf.inHiddenImages(f)
	}
}

// toggleHidden hides v, a rule or image, or shows it again when it is hidden.
// A nil v only reports that there is no such noun to hide.
func (m *Model) toggleHidden(v *facetValue, noun string) tea.Cmd {
	if v == nil {
		m.flashMsg = "No " + noun + " selected"
	} else {
		if v.FacetID == facetImage {
			noun = "image"
		}
		v.Excluded = !v.Excluded
		v.Selected = false // A value cannot be both selected and hidden.
		if v.Excluded {
			m.flashMsg = "Hid " + noun + ": " + types.SanitizeDisplay(v.Value)
		} else {
			m.flashMsg = "Showing " + noun + ": " + types.SanitizeDisplay(v.Value)
		}
		m.findings.skipHidden(m.shownByFacets())
		m.applyFilters()
	}
	return tea.Tick(2*time.Second, func(time.Time) tea.Msg { return clearFlashMsg{} })
}

// toggleHiddenCurrent hides or shows the rule or image under the filters cursor,
// or hides the rule of the selected finding when another pane has focus.
func (m *Model) toggleHiddenCurrent() tea.Cmd {
	if m.focus == paneFilters {
		return m.toggleHidden(m.filters.currentHideable(), "rule or image")
	}
	var rule *facetValue
	if f := m.findings.selectedFinding(); f != nil {
		rule = m.filters.facets.value(facetRuleName, f.RuleName)
	}
	return m.toggleHidden(rule, "rule")
}

// hideImage hides the image of the first location that the details pane shows.
// In the filters pane it acts on the image under the cursor.
func (m *Model) hideImage() tea.Cmd {
	var image *facetValue
	if m.focus == paneFilters {
		if v := m.filters.currentHideable(); v != nil && v.FacetID == facetImage {
			image = v
		}
	} else if match := m.details.selectedMatch(); match != nil {
		for _, o := range match.Occurrences {
			if !m.details.repoFilter.shows(o) {
				continue
			}
			if name, ok := strings.CutPrefix(imageKey(o), dockerScheme); ok {
				image = m.filters.facets.value(facetImage, name)
				break
			}
		}
	}
	return m.toggleHidden(image, "image")
}

// handleRightClick hides or shows the rule or image at a filters row, or hides
// the rule at a findings row.
func (m *Model) handleRightClick(x, y int) tea.Cmd {
	switch m.hitTestPane(x, y, m.height-2) {
	case paneFilters:
		idx := y - 2 + m.filters.offset // title + border top
		if y < 2 || idx >= len(m.filters.items) {
			return nil
		}
		m.setFocus(paneFilters)
		m.filters.cursor = idx
		if m.filters.currentHideable() == nil {
			return nil
		}
	case paneFindings:
		idx := y - 4 + m.findings.offset // title + border top + header + separator
		if y < 4 || idx >= len(m.findings.rows) {
			return nil
		}
		m.setFocus(paneFindings)
		m.findings.cursor = idx
	default:
		return nil
	}
	return m.toggleHiddenCurrent()
}

func (m *Model) copySecretToClipboard() tea.Cmd {
	var secret string

	// If viewing a match in details, copy the match's highlighted value
	if m.focus == paneDetails {
		if match := m.details.selectedMatch(); match != nil {
			secret = string(match.Snippet.Matching)
		}
	}

	// Fall back to finding's first group
	if secret == "" {
		f := m.findings.selectedFinding()
		if f == nil || len(f.Groups) == 0 {
			m.flashMsg = "No secret to copy"
			return tea.Tick(2*time.Second, func(time.Time) tea.Msg { return clearFlashMsg{} })
		}
		secret = string(f.Groups[0])
	}

	// Set clipboard via OSC 52 (written to terminal on next render)
	m.pendingClipboard = secret

	// Flash message: sanitize repo-controlled bytes before they reach the
	// terminal, flatten newlines (the flash is a single line), and truncate
	// by display width so a multibyte rune is never split.
	display := strings.ReplaceAll(sanitizeForDisplay([]byte(secret)), "\n", ".")
	if ansi.StringWidth(display) > 40 {
		display = ansi.Truncate(display, 40, "...")
	}
	m.flashMsg = fmt.Sprintf("Copied: %s", display)

	return tea.Tick(2*time.Second, func(time.Time) tea.Msg { return clearFlashMsg{} })
}

func (m *Model) setAnnotation(status string) {
	switch m.focus {
	case paneFindings:
		f := m.findings.selectedFinding()
		if f == nil {
			return
		}
		// Toggle: if same status, clear it
		if f.AnnotationStatus == status {
			f.AnnotationStatus = ""
			_ = m.data.setFindingAnnotation(f.FindingID, "", f.Comment)
		} else {
			f.AnnotationStatus = status
			_ = m.data.setFindingAnnotation(f.FindingID, status, f.Comment)
		}
	case paneDetails:
		match := m.details.selectedMatch()
		if match == nil {
			return
		}
		if match.AnnotationStatus == status {
			match.AnnotationStatus = ""
			_ = m.data.setMatchAnnotation(match.StructuralID, "", match.Comment)
		} else {
			match.AnnotationStatus = status
			_ = m.data.setMatchAnnotation(match.StructuralID, status, match.Comment)
		}
	}
}

func (m *Model) moveNext() {
	switch m.focus {
	case paneFindings:
		if m.findings.cursor < len(m.findings.rows)-1 {
			m.findings.cursor++
			m.findings.ensureVisible()
			if f := m.findings.selectedFinding(); f != nil {
				m.details.setFinding(f)
			}
		}
	case paneDetails:
		m.details.nextMatch()
	}
}

func (m *Model) startComment() {
	switch m.focus {
	case paneFindings:
		f := m.findings.selectedFinding()
		if f == nil {
			return
		}
		m.commentTarget = "finding"
		m.commentID = f.FindingID
		m.commentInput = f.Comment
	case paneDetails:
		match := m.details.selectedMatch()
		if match == nil {
			return
		}
		m.commentTarget = "match"
		m.commentID = match.StructuralID
		m.commentInput = match.Comment
	}
	m.activeOverlay = overlayComment
}

func (m *Model) saveComment() {
	switch m.commentTarget {
	case "finding":
		f := m.findings.selectedFinding()
		if f != nil {
			f.Comment = m.commentInput
			_ = m.data.setFindingAnnotation(f.FindingID, f.AnnotationStatus, f.Comment)
		}
	case "match":
		match := m.details.selectedMatch()
		if match != nil {
			match.Comment = m.commentInput
			_ = m.data.setMatchAnnotation(match.StructuralID, match.AnnotationStatus, match.Comment)
		}
	}
}

func (m *Model) openSource() tea.Cmd {
	match := m.details.selectedMatch()
	if match == nil {
		return nil
	}

	if path, ok := onDiskPath(match); ok {
		return m.openInPager(path, match.Location.Source.Start.Line)
	}

	// Fallback: show snippet in overlay
	var sb strings.Builder
	if len(match.Snippet.Before) > 0 {
		sb.WriteString(sanitizeForDisplay(match.Snippet.Before))
	}
	sb.WriteString(sanitizeForDisplay(match.Snippet.Matching))
	if len(match.Snippet.After) > 0 {
		sb.WriteString(sanitizeForDisplay(match.Snippet.After))
	}

	m.sourceContent = sb.String()
	m.sourceOffset = 0
	m.activeOverlay = overlaySource
	return nil
}

// onDiskPath returns the first scanned file of match that exists on disk: a
// FileProvenance path, else a git working-tree location (which a --git scan
// reports as GitProvenance, not FileProvenance). A committed location is
// never returned; the file at its path may differ from the committed blob.
func onDiskPath(match *matchRow) (string, bool) {
	exists := func(p string) bool {
		_, err := os.Stat(p)
		return err == nil
	}
	for _, prov := range match.Provenance {
		if fp, ok := prov.(types.FileProvenance); ok && exists(fp.FilePath) {
			return fp.FilePath, true
		}
	}
	for _, o := range match.Occurrences {
		if o.Kind == "git" && o.WorkingTree && o.AbsolutePath != "" && exists(o.AbsolutePath) {
			return o.AbsolutePath, true
		}
	}
	return "", false
}

func (m *Model) openInPager(filePath string, line int) tea.Cmd {
	name, args, env := pagerCommand(filePath, line)
	// #nosec G204 -- name is the user's own $PAGER (or less), run without a shell on a path they chose to open; pagerCommand hardens less.
	c := exec.Command(name, args...)
	if len(env) > 0 {
		c.Env = append(os.Environ(), env...)
	}
	return tea.ExecProcess(c, func(err error) tea.Msg {
		return pagerFinishedMsg{err: err}
	})
}

// pagerCommand returns the program, arguments and extra environment that show
// path at line: $PAGER, or less when it is unset. An absolute path cannot
// start with "-" or "+", so no pager reads it as an option or an initial
// command. less, by bare name or by path, with or without .exe and in any
// case (Windows and macOS file systems ignore case), also gets -L, so a LESSOPEN
// preprocessor never runs on the file, "--" to end its options, and
// LESSSECURE=1 in its environment, which turns off shell escapes, the editor
// and input preprocessors.
func pagerCommand(path string, line int) (name string, args, env []string) {
	name = cmp.Or(os.Getenv("PAGER"), "less")
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	} else if !filepath.IsAbs(path) {
		path = "." + string(filepath.Separator) + path
	}
	if isLess(name) {
		args = append(args, "-L")
		if line > 0 {
			args = append(args, fmt.Sprintf("+%d", line))
		}
		args = append(args, "--")
		env = []string{"LESSSECURE=1"}
	}
	return name, append(args, path), env
}

// isLess reports whether the pager name runs less: its base name, without a
// ".exe" suffix in any case, is "less" in any case.
func isLess(name string) bool {
	base := filepath.Base(name)
	if len(base) > len(".exe") && strings.EqualFold(base[len(base)-len(".exe"):], ".exe") {
		base = base[:len(base)-len(".exe")]
	}
	return strings.EqualFold(base, "less")
}

// updateLayout sizes the panes for the terminal. A list whose size changed
// scrolls to keep its cursor in view.
func (m *Model) updateLayout() {
	if m.width <= 0 || m.height <= 0 {
		return // size not known yet
	}
	contentHeight := m.height - 2 // status bar + padding
	findingsHeight := contentHeight * 40 / 100
	dataWidth := m.width
	if m.showFilters {
		filtersWidth := m.width * m.filterWidthPct / 100
		dataWidth -= filtersWidth
		if m.filters.width != filtersWidth || m.filters.height != contentHeight {
			m.filters.setSize(filtersWidth, contentHeight)
			m.filters.ensureVisible()
		}
	}
	if m.findings.width != dataWidth || m.findings.height != findingsHeight {
		m.findings.setSize(dataWidth, findingsHeight)
		m.findings.ensureVisible()
	}
	m.details.setSize(dataWidth, contentHeight-findingsHeight)
}

// Close releases resources held by the model.
func (m *Model) Close() error {
	if m.data != nil {
		return m.data.close()
	}
	return nil
}

// renderHelp generates help text.
func renderHelp() string {
	return `Titus Explore - Interactive Findings Browser

NAVIGATION
  j/k or Up/Down    Move cursor up/down
  h/l or Left/Right Navigate matches (details) or collapse/expand (filters)
  Ctrl+f/Ctrl+b     Page down/up
  g/G               Jump to top/bottom

FOCUS
  F1                Focus filters pane
  f                 Focus findings pane
  d                 Focus details pane
  F7                Toggle filters pane visibility

FILTERS
  x or Space        Toggle filter value
  Ctrl+r            Reset all filters and show everything hidden
                    (in the filters pane)
  -                 Hide the rule or image under the cursor in the filters pane,
                    else the selected finding's rule (or right-click it)
  i                 Hide the image of the first location shown in details
                    Hidden rules and images are marked "-" in the filters pane;
                    press - there to show one again. A finding that is also
                    somewhere else stays, without its hidden locations

EXCLUSIONS
  /                 Open exclusion pattern editor
                    Patterns are case-sensitive substring matches
                    Applied to repository paths and image names
                    re:REGEX hides findings by their matched text and the
                    unbroken text right before it, e.g. re:(?i)sha(256|512)[-=:]
                    A finding stays if any of its matches does not fit

LAYOUT
  [/]               Resize filter pane (narrower/wider)

ANNOTATIONS
  a                 Toggle accept on finding/match
  r                 Toggle reject on finding/match
  A                 Accept and move to next
  R                 Reject and move to next
  c                 Add/edit comment

VIEWS
  s                 Cycle sort: newest first (the default), then each column
  e                 Expand/collapse long values and locations in details
                    (or click a "more"/"hide" line)
  o                 Open source (pager for files, overlay for git)
  ?                 Toggle this help screen

CLIPBOARD
  y                 Copy secret value to clipboard

TIP: Hold Shift to select text with your mouse in the TUI.

QUIT
  q                 Quit
  Ctrl+c            Force quit
`
}
