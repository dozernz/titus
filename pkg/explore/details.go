package explore

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
	"github.com/praetorian-inc/titus/pkg/commitlink"
	"github.com/praetorian-inc/titus/pkg/types"
)

// detailsPane shows match details for the selected finding.
type detailsPane struct {
	finding *findingRow
	// repoFilter is the Repository and Image facet selection; empty shows every location.
	repoFilter map[string]bool
	// visibleMatchIdx holds the indexes into finding.Matches of the matches
	// navigable under repoFilter. matchCursor indexes this slice.
	visibleMatchIdx []int
	matchCursor     int
	width           int
	height          int
	offset          int // scroll offset for content
	focused         bool
	// expanded holds the keys of the expanded sections. Pane copies share the
	// map, so it is replaced, never modified.
	expanded map[string]bool
	// cache holds the rendered location block of the selected match. It is a
	// pointer so the copies bubbletea makes of the pane share one cache.
	cache *locationsCache
}

// locationsCache holds the rendered location and source lines of one match:
// the only part of the pane whose size grows with the data. Every input the
// lines depend on is part of the key, so in-place edits elsewhere in the pane
// (annotations, comments, the match cursor) need no invalidation. The filter
// is keyed by value, not by a counter, so pane copies that share the cache
// can never read lines rendered under another copy's filter.
type locationsCache struct {
	match    *matchRow
	filter   map[string]bool // a private clone of the repo filter
	width    int
	expanded bool
	lines    []string
	toggle   int // index in lines of the expand/collapse line, or -1
}

// maxValueLines is how many lines of a matched value a collapsed section shows.
const maxValueLines = 4

// Section keys of detailsPane.expanded. A capture group's key is its label
// after groupSection or namedGroupSection.
const (
	locationsSection  = "locations"
	snippetSection    = "snippet"
	groupSection      = "group:"
	namedGroupSection = "named:"
)

// toggle is a line that expands or collapses a section when clicked.
type toggle struct {
	line    int // index in the lines it was rendered with
	section string
}

func newDetailsPane() detailsPane {
	return detailsPane{cache: &locationsCache{}}
}

// setFinding shows f under the current repo filter, starting on its first
// visible match with every section collapsed.
func (dp *detailsPane) setFinding(f *findingRow) {
	dp.finding = f
	dp.expanded = nil
	dp.matchCursor = 0
	dp.offset = 0
	dp.recomputeVisibleMatches()
}

// setRepoFilter sets the Repository facet selection used to narrow locations
// and match navigation. Like setFinding, it returns the pane to the first
// visible match at the top, so the two calls give the same result in either
// order. Callers pass a fresh map and never modify it afterwards.
func (dp *detailsPane) setRepoFilter(sel map[string]bool) {
	dp.repoFilter = sel
	dp.matchCursor = 0
	dp.offset = 0
	dp.recomputeVisibleMatches()
}

// recomputeVisibleMatches lists the matches h/l can visit: every match when no
// repository is selected, otherwise those with at least one visible location.
func (dp *detailsPane) recomputeVisibleMatches() {
	dp.visibleMatchIdx = dp.visibleMatchIdx[:0]
	if dp.finding == nil {
		return
	}
	for i, m := range dp.finding.Matches {
		if dp.hasVisibleLocation(m) {
			dp.visibleMatchIdx = append(dp.visibleMatchIdx, i)
		}
	}
}

// hasVisibleLocation reports whether m is navigable under repoFilter, without
// copying its occurrences. A match whose locations failed to load or were
// truncated stays navigable, so its warning is not hidden by a facet (S1).
func (dp *detailsPane) hasVisibleLocation(m *matchRow) bool {
	if len(dp.repoFilter) == 0 || matchLocationsUnknown(m) {
		return true
	}
	return slices.ContainsFunc(m.Occurrences, func(o types.Occurrence) bool {
		k := facetKey(o)
		return k != "" && dp.repoFilter[k]
	})
}

// toggleSection expands or collapses one section.
func (dp *detailsPane) toggleSection(section string) {
	expanded := maps.Clone(dp.expanded)
	if expanded == nil {
		expanded = make(map[string]bool)
	}
	expanded[section] = !expanded[section]
	dp.expanded = expanded

	// Collapsing a long value can leave the view below it: scroll back up to
	// what is left of it.
	_, toggles := dp.layout()
	for _, t := range toggles {
		if t.section == section && t.line < dp.offset {
			dp.offset = max(0, t.line-maxValueLines)
		}
	}
	dp.offset = min(dp.offset, dp.maxOffset())
}

// toggleAll expands every section, or collapses them all when none is left to
// expand.
func (dp *detailsPane) toggleAll() {
	_, toggles := dp.layout()
	expanded := make(map[string]bool, len(toggles))
	for _, t := range toggles {
		if !dp.expanded[t.section] {
			for _, t := range toggles {
				expanded[t.section] = true
			}
			break
		}
	}
	dp.expanded = expanded
	dp.offset = min(dp.offset, dp.maxOffset())
}

// clickRow handles a click on a visible content row, counted from 0.
func (dp *detailsPane) clickRow(row int) {
	if row < 0 || row >= dp.visibleRows() {
		return
	}
	content, toggles := dp.layout()
	// The same clamp as View, so the row is the line the user sees.
	line := min(dp.offset, max(0, content.len()-1)) + row
	for _, t := range toggles {
		if t.line == line {
			dp.toggleSection(t.section)
			return
		}
	}
}

// nextMatch moves to the next visible match, if there is one.
func (dp *detailsPane) nextMatch() {
	if dp.matchCursor < len(dp.visibleMatchIdx)-1 {
		dp.matchCursor++
		dp.offset = 0
	}
}

func (dp detailsPane) selectedMatch() *matchRow {
	if dp.finding == nil || dp.matchCursor < 0 || dp.matchCursor >= len(dp.visibleMatchIdx) {
		return nil
	}
	return dp.finding.Matches[dp.visibleMatchIdx[dp.matchCursor]]
}

func (dp detailsPane) Update(msg tea.Msg) (detailsPane, tea.Cmd) {
	if !dp.focused {
		return dp, nil
	}

	keyMsg, ok := msg.(tea.KeyMsg)
	if !ok {
		return dp, nil
	}

	switch {
	case keyMatches(keyMsg, defaultKeys.Up):
		dp.offset = max(0, min(dp.offset, dp.maxOffset())-1)
	case keyMatches(keyMsg, defaultKeys.Down):
		dp.offset = min(dp.offset+1, dp.maxOffset())
	case keyMatches(keyMsg, defaultKeys.Left):
		if dp.matchCursor > 0 {
			dp.matchCursor--
			dp.offset = 0
		}
	case keyMatches(keyMsg, defaultKeys.Right):
		dp.nextMatch()
	case keyMatches(keyMsg, defaultKeys.Home):
		dp.offset = 0
	case keyMatches(keyMsg, defaultKeys.PageDown):
		dp.offset = min(dp.offset+dp.visibleRows(), dp.maxOffset())
	case keyMatches(keyMsg, defaultKeys.PageUp):
		dp.offset = max(0, min(dp.offset, dp.maxOffset())-dp.visibleRows())
	}

	return dp, nil
}

// maxOffset is the largest scroll offset that still fills the pane, so
// scrolling past the end never accumulates hidden offset.
func (dp detailsPane) maxOffset() int {
	return max(0, dp.content().len()-dp.visibleRows())
}

func (dp detailsPane) View() string {
	if dp.width <= 0 || dp.height <= 0 {
		return ""
	}

	contentWidth := max(0, dp.width-4)
	c := dp.content()

	// Apply scroll offset
	offset := min(dp.offset, max(0, c.len()-1))
	visibleLines := c.window(offset, dp.visibleRows())

	var b strings.Builder
	for i, line := range visibleLines {
		b.WriteString(padRight(ansi.Truncate(line, contentWidth, ""), contentWidth))
		if i < len(visibleLines)-1 {
			b.WriteString("\n")
		}
	}
	// Fill empty
	for i := len(visibleLines); i < dp.visibleRows(); i++ {
		b.WriteString(strings.Repeat(" ", contentWidth))
		if i < dp.visibleRows()-1 {
			b.WriteString("\n")
		}
	}

	title := titleStyle.Render(" Details ")

	borderStyle := inactiveBorderStyle
	if dp.focused {
		borderStyle = activeBorderStyle
	}

	content := borderStyle.
		Width(dp.width - 2).
		Height(dp.height - 3).
		Render(b.String())

	return lipgloss.JoinVertical(lipgloss.Left, title, content)
}

// paneContent is the pane's lines before scrolling and clipping, kept in
// parts so the large cached location block is never copied.
type paneContent [][]string

func (c paneContent) len() int {
	n := 0
	for _, part := range c {
		n += len(part)
	}
	return n
}

// window returns at most n lines starting at line off.
func (c paneContent) window(off, n int) []string {
	var out []string
	for _, part := range c {
		if off >= len(part) {
			off -= len(part)
			continue
		}
		take := part[off:min(len(part), off+n-len(out))]
		out = append(out, take...)
		off = 0
		if len(out) == n {
			break
		}
	}
	return out
}

// content returns the pane's lines in parts.
func (dp detailsPane) content() paneContent {
	content, _ := dp.layout()
	return content
}

// layout returns the pane's lines in parts, and its toggles by line. Only the location block is
// cached; the parts around it are bounded in size and rebuilt per call so
// in-place edits (annotations, comments) show at once.
func (dp detailsPane) layout() (paneContent, []toggle) {
	if dp.finding == nil {
		return paneContent{{"  No finding selected"}}, nil
	}

	contentWidth := max(0, dp.width-4)
	head, toggles := renderFindingHeader(dp.finding, contentWidth, dp.expanded)

	m := dp.selectedMatch()
	if m == nil {
		return paneContent{append(head, "  No matches")}, toggles
	}
	head = append(head,
		fmt.Sprintf("  %s", headerRowStyle.Render(fmt.Sprintf("Match %d/%d (h/l to navigate)", dp.matchCursor+1, len(dp.visibleMatchIdx)))),
		"  "+strings.Repeat("─", min(40, max(0, contentWidth-4))))
	body, locations := dp.matchBody(m, contentWidth)
	if locations >= 0 {
		toggles = append(toggles, toggle{len(head) + locations, locationsSection})
	}
	tail, tailToggles := renderMatchTail(m, contentWidth, dp.expanded)
	for _, t := range tailToggles {
		toggles = append(toggles, toggle{len(head) + len(body) + t.line, t.section})
	}
	return paneContent{head, body, tail}, toggles
}

// matchBody returns the cached location and source lines of m and the index of
// the expand/collapse line among them (-1 for none), rendering them only when
// the match, the repo filter, the width or the expansion changed.
func (dp detailsPane) matchBody(m *matchRow, width int) ([]string, int) {
	c := dp.cache
	expanded := dp.expanded[locationsSection]
	if c == nil {
		return renderMatchBody(m, dp.repoFilter, width, expanded)
	}
	if c.match != m || c.width != width || c.expanded != expanded || !maps.Equal(c.filter, dp.repoFilter) {
		lines, toggle := renderMatchBody(m, dp.repoFilter, width, expanded)
		*c = locationsCache{match: m, filter: maps.Clone(dp.repoFilter), width: width,
			expanded: expanded, lines: lines, toggle: toggle}
	}
	return c.lines, c.toggle
}

// appendValue appends the lines of a matched value. When there are more than
// maxValueLines, it cuts them unless section is expanded, and adds a toggle
// line below, which keeps an expanded value in one piece for copying.
func appendValue(lines []string, toggles []toggle, value []string, indent, section string, expanded map[string]bool) ([]string, []toggle) {
	rest := len(value) - maxValueLines
	if rest <= 0 {
		return append(lines, value...), toggles
	}
	if !expanded[section] {
		value = value[:maxValueLines]
	}
	lines = append(lines, value...)
	toggles = append(toggles, toggle{len(lines), section})
	return append(lines, indent+helpKeyStyle.Render(toggleText(rest, "line", expanded[section]))), toggles
}

// renderGroup renders a labeled capture group, wrapped to maxWidth with its
// continuation lines aligned under the value. It returns the value's indent too.
func renderGroup(margin, label string, val []byte, maxWidth int) (lines []string, indent string) {
	labelWidth := len(margin) + ansi.StringWidth(label) + 1
	indent = strings.Repeat(" ", labelWidth)
	lead := margin + fieldLabelStyle.Render(label) + " "
	for _, line := range wrapLine(strings.TrimRight(sanitizeForDisplay(val), "\n"), max(1, maxWidth-labelWidth)) {
		lines = append(lines, lead+snippetMatchStyle.Render(line))
		lead = indent
	}
	return lines, indent
}

// renderFindingHeader renders the finding-level lines above the match.
func renderFindingHeader(f *findingRow, contentWidth int, expanded map[string]bool) ([]string, []toggle) {
	var lines []string
	var toggles []toggle

	// Finding header
	lines = append(lines, fmt.Sprintf("  %s %s",
		fieldLabelStyle.Render("Rule:"),
		fieldValueStyle.Render(types.SanitizeDisplay(fmt.Sprintf("%s (%s)", f.RuleName, f.RuleID)))))

	if len(f.Categories) > 0 {
		lines = append(lines, fmt.Sprintf("  %s %s",
			fieldLabelStyle.Render("Categories:"),
			fieldValueStyle.Render(types.SanitizeDisplay(strings.Join(f.Categories, ", ")))))
	}

	// Groups with named groups if available
	for i, g := range f.Groups {
		label := fmt.Sprintf("Group %d:", i+1)
		value, indent := renderGroup("  ", label, g, contentWidth)
		lines, toggles = appendValue(lines, toggles, value, indent, groupSection+label, expanded)
	}

	if f.AnnotationStatus != "" {
		lines = append(lines, fmt.Sprintf("  %s %s",
			fieldLabelStyle.Render("Status:"),
			renderAnnotationStatus(f.AnnotationStatus)))
	}
	if f.Comment != "" {
		lines = append(lines, fmt.Sprintf("  %s %s",
			fieldLabelStyle.Render("Comment:"),
			fieldValueStyle.Render(types.SanitizeDisplay(f.Comment))))
	}

	return append(lines, ""), toggles
}

// renderMatchDetails renders the lines of a match, with its locations expanded
// and its other sections collapsed.
func renderMatchDetails(m *matchRow, sel map[string]bool, maxWidth int) []string {
	body, _ := renderMatchBody(m, sel, maxWidth, true)
	tail, _ := renderMatchTail(m, maxWidth, nil)
	return slices.Concat(body, tail)
}

// renderMatchBody renders the parts of a match that grow with the data: its
// locations and the details of its extended sources. The second result is the
// index of the expand/collapse line, or -1.
func renderMatchBody(m *matchRow, sel map[string]bool, maxWidth int, expanded bool) ([]string, int) {
	lines, toggle := renderLocations(m, sel, maxWidth, expanded)
	return append(lines, renderSourceDetails(m.Provenance, sel)...), toggle
}

// renderMatchTail renders the bounded per-match lines below the locations.
func renderMatchTail(m *matchRow, maxWidth int, expanded map[string]bool) ([]string, []toggle) {
	var lines []string
	var toggles []toggle

	// Blob
	lines = append(lines, fmt.Sprintf("  %s %s",
		fieldLabelStyle.Render("Blob:"),
		fieldValueStyle.Render(m.BlobID.Hex())))

	// Range of the match within the blob
	if m.Location.Source.Start.Line > 0 {
		lines = append(lines, fmt.Sprintf("  %s %d:%d - %d:%d (bytes %d-%d)",
			fieldLabelStyle.Render("Range:"),
			m.Location.Source.Start.Line, m.Location.Source.Start.Column,
			m.Location.Source.End.Line, m.Location.Source.End.Column,
			m.Location.Offset.Start, m.Location.Offset.End))
	}

	// Validation
	if m.ValidationStatus != "" {
		valLine := fmt.Sprintf("  %s %s",
			fieldLabelStyle.Render("Validation:"),
			renderValidationStatus(m.ValidationStatus))
		if m.Confidence > 0 {
			valLine += fmt.Sprintf(" (%.2f)", m.Confidence)
		}
		if m.Message != "" {
			valLine += " - " + types.SanitizeDisplay(m.Message)
		}
		lines = append(lines, valLine)
	}

	// Named groups
	if len(m.NamedGroups) > 0 {
		lines = append(lines, fmt.Sprintf("  %s", fieldLabelStyle.Render("Named Groups:")))
		// Sorted, so that the lines keep their place between renders.
		for _, name := range slices.Sorted(maps.Keys(m.NamedGroups)) {
			value, indent := renderGroup("    ", types.SanitizeDisplay(name)+":", m.NamedGroups[name], maxWidth)
			lines, toggles = appendValue(lines, toggles, value, indent, namedGroupSection+name, expanded)
		}
	}

	// Match annotation
	if m.AnnotationStatus != "" {
		lines = append(lines, fmt.Sprintf("  %s %s",
			fieldLabelStyle.Render("Status:"),
			renderAnnotationStatus(m.AnnotationStatus)))
	}
	if m.Comment != "" {
		lines = append(lines, fmt.Sprintf("  %s %s",
			fieldLabelStyle.Render("Comment:"),
			fieldValueStyle.Render(types.SanitizeDisplay(m.Comment))))
	}

	// Snippet
	lines = append(lines, "")
	lines = append(lines, fmt.Sprintf("  %s", fieldLabelStyle.Render("Snippet:")))

	snippetWidth := maxWidth - 6
	before := strings.TrimRight(sanitizeForDisplay(m.Snippet.Before), "\n\r")
	matching := sanitizeForDisplay(m.Snippet.Matching)
	after := strings.TrimLeft(sanitizeForDisplay(m.Snippet.After), "\n\r")

	// Render snippet lines
	for _, line := range strings.Split(before, "\n") {
		if line != "" {
			lines = append(lines, "    "+snippetContextStyle.Render(truncateString(line, snippetWidth)))
		}
	}
	var matched []string
	for _, line := range strings.Split(matching, "\n") {
		matched = append(matched, "    "+snippetMatchStyle.Render(truncateString(line, snippetWidth)))
	}
	lines, toggles = appendValue(lines, toggles, matched, "    ", snippetSection, expanded)
	for _, line := range strings.Split(after, "\n") {
		if line != "" {
			lines = append(lines, "    "+snippetContextStyle.Render(truncateString(line, snippetWidth)))
		}
	}

	return lines, toggles
}

// renderLocations renders the "Locations N:" heading and one line per location
// visible under sel, using the shared human line format. Each line is
// sanitized, then word-wrapped with a 6-space continuation indent. When the
// locations could not be loaded, it says so instead of showing a count.
//
// With more than one location, a line after the first one expands or collapses
// the rest; the second result is its index, or -1. It stays in the same place in
// both states, so a second click undoes the first.
func renderLocations(m *matchRow, sel map[string]bool, maxWidth int, expanded bool) ([]string, int) {
	wrapWidth := max(1, maxWidth-6)
	toggle := -1
	var lines []string
	appendWrapped := func(text string) {
		for j, part := range wrapWords(text, wrapWidth) {
			indent := "      "
			if j == 0 {
				indent = "    "
			}
			lines = append(lines, indent+fieldValueStyle.Render(part))
		}
	}

	if m.LocationsErr != nil {
		lines = append(lines, "  "+fieldLabelStyle.Render("Locations unavailable:"))
		appendWrapped(types.SanitizeDisplay(m.LocationsErr.Error()))
	} else {
		vis := visibleOccurrences(m.Occurrences, sel)
		disp := types.DisambiguateDisplay(vis)
		lines = append(lines, "  "+fieldLabelStyle.Render(fmt.Sprintf("Locations %d:", len(vis))))
		for i, o := range vis {
			appendWrapped(types.SanitizeDisplay(types.FormatLine(o, m.Location.Source.Start.Line, disp[i])))
			if u := commitlink.URL(o); u != "" {
				appendWrapped(types.SanitizeDisplay(u))
			}
			if rest := len(vis) - 1; i == 0 && rest > 0 {
				toggle = len(lines)
				lines = append(lines, "    "+helpKeyStyle.Render(toggleText(rest, "location", expanded)))
				if !expanded {
					break
				}
			}
		}
	}
	if m.ProvenanceErr != nil {
		// Without provenance the truncation notice and the extended-source
		// details below cannot be shown, so say why. Both lines wrap, so a
		// narrow pane never clips the warning.
		appendWrapped("Provenance unavailable; locations may be incomplete:")
		appendWrapped(types.SanitizeDisplay(m.ProvenanceErr.Error()))
	}
	if types.LocationsTruncated(m.Provenance) {
		appendWrapped(types.LocationsTruncatedNotice)
	}
	return lines, toggle
}

// toggleText labels the line that shows or hides the last rest items of a
// section; noun names one item.
func toggleText(rest int, noun string, expanded bool) string {
	if rest != 1 {
		noun += "s"
	}
	if expanded {
		return fmt.Sprintf("▾ hide %d %s (click or e)", rest, noun)
	}
	return fmt.Sprintf("▸ %d more %s (click or e)", rest, noun)
}

// extendedFields lists the extended-source payload fields shown below the
// locations. The location line already carries the source and path.
var extendedFields = []struct{ label, key string }{
	{"Title:", "title"},
	{"Name:", "name"},
	{"Owner:", "owner"},
	{"URL:", "url"},
	{"Team:", "team"},
	{"Project:", "project"},
	{"Space:", "space"},
	{"Channel:", "channel"},
	{"Author:", "author"},
}

// renderSourceDetails renders the identifying fields of each extended-source
// provenance whose source is visible under sel. Every value is sanitized.
func renderSourceDetails(provs []types.Provenance, sel map[string]bool) []string {
	var lines []string
	field := func(label, value string) {
		lines = append(lines, fmt.Sprintf("  %s %s",
			fieldLabelStyle.Render(label),
			fieldValueStyle.Render(types.SanitizeDisplay(value))))
	}
	for _, prov := range provs {
		p, ok := prov.(types.ExtendedProvenance)
		if !ok {
			continue
		}
		if len(sel) > 0 && !slices.ContainsFunc(types.OccurrencesOf(p), func(o types.Occurrence) bool { return sel[facetKey(o)] }) {
			continue
		}
		if id := extendedID(p.Payload); id != "" {
			field(extendedIDLabel(p.Payload["entityType"]), id)
		}
		for _, f := range extendedFields {
			if v, _ := p.Payload[f.key].(string); v != "" {
				field(f.label, v)
			}
		}
	}
	return lines
}

func extendedID(payload map[string]any) string {
	if id, _ := payload["identifier"].(string); id != "" {
		return id
	}
	id, _ := payload["pageID"].(string)
	return id
}

func extendedIDLabel(entityType any) string {
	switch entityType {
	case "issue":
		return "Issue:"
	case "document":
		return "Document:"
	case "projectUpdate":
		return "Update:"
	default:
		return "ID:"
	}
}

// wrapLine splits a string into lines of at most maxWidth terminal cells.
// Existing newlines in the input are respected. Wrapping by display width,
// not by rune, keeps wide characters (CJK, emoji) from overflowing the pane,
// where the final clip would otherwise drop the end of the line.
func wrapLine(s string, maxWidth int) []string {
	if maxWidth <= 0 {
		return []string{s}
	}
	return strings.Split(ansi.Hardwrap(s, maxWidth, true), "\n")
}

// wrapWords splits a string into lines of at most maxWidth terminal cells,
// breaking at spaces so a token such as a commit hash stays on one row. Only a
// single word wider than maxWidth is hard-broken. Secret values use wrapLine
// instead, where hard wrapping is intended.
func wrapWords(s string, maxWidth int) []string {
	if maxWidth <= 0 {
		return []string{s}
	}
	return strings.Split(ansi.Wrap(s, maxWidth, ""), "\n")
}

func (dp detailsPane) visibleRows() int {
	return max(1, dp.height-4)
}

func (dp *detailsPane) setSize(w, h int) {
	dp.width = w
	dp.height = h
}
