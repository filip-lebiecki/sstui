package ui

import (
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"sstui/model"

	"github.com/charmbracelet/lipgloss"
	"github.com/charmbracelet/x/ansi"
)

// colGap is the number of spaces rendered between every pair of columns.
const colGap = 1

// minColWidth is the floor an expandable column may be shrunk to when the row
// would otherwise overflow the terminal.
const minColWidth = 5

// SortDir is the sort direction.
type SortDir int

const (
	SortAsc SortDir = iota
	SortDesc
)

// TableColumn defines a column in the connection table.
type TableColumn struct {
	Key       string
	Title     string
	Width     int
	BaseWidth int
	Expand    bool
	// AlignRight right-aligns the column's cells and header, for numbers
	// that must line up (latencies).
	AlignRight bool
	Render     func(*model.Connection) string
	SortFunc   func(a, b *model.Connection) bool
}

var (
	colDim     = lipgloss.Color("#666")
	colAddr    = lipgloss.Color("#adb5bd")
	colPort    = lipgloss.Color("#74c0fc")
	colRTTOk   = lipgloss.Color("#51cf66")
	colRTTMid  = lipgloss.Color("#ffd43b")
	colRTTHi   = lipgloss.Color("#ffa94d")
	colQ       = lipgloss.Color("#ffd43b")
	colTX      = lipgloss.Color("#51cf66")
	colRX      = lipgloss.Color("#da77f2")
	colRetrans = lipgloss.Color("#ff6b6b")
	colKA      = lipgloss.Color("#868e96")
	colProc    = lipgloss.Color("#fff")
	colPID     = lipgloss.Color("#888")
)

func colorize(s string, c lipgloss.Color) string {
	return lipgloss.NewStyle().Foreground(c).Render(s)
}

func renderAddrPort(addr, port string) string {
	return colorize(addr+":", colAddr) + colorize(port, colPort)
}

var defaultColumns = []TableColumn{
	{
		Key:   "signal",
		Title: "",
		Width: 1,
		Render: func(c *model.Connection) string {
			return RenderSignalBar(c.Signals)
		},
		SortFunc: nil,
	},
	{
		Key:   "proto",
		Title: "Proto",
		Width: 6, // fits the "Proto↑/↓" sort-arrow header
		Render: func(c *model.Connection) string {
			return colorize(strings.ToUpper(c.Protocol), ProtoColor(c.Protocol))
		},
		SortFunc: func(a, b *model.Connection) bool { return a.Protocol < b.Protocol },
	},
	{
		Key:   "state",
		Title: "State",
		Width: 10, // fits the longest state names (CLOSE-WAIT, FIN-WAIT-1, UDP_ACTIVE)
		Render: func(c *model.Connection) string {
			return colorize(c.State, StateColor(c.State))
		},
		SortFunc: func(a, b *model.Connection) bool { return a.State < b.State },
	},
	{
		Key:       "local",
		Title:     "Local",
		Width:     16,
		BaseWidth: 16,
		Expand:    true,
		Render:    func(c *model.Connection) string { return renderAddrPort(c.LocalAddr, c.LocalPort) },
		SortFunc: func(a, b *model.Connection) bool {
			return a.LocalAddr+a.LocalPort < b.LocalAddr+b.LocalPort
		},
	},
	{
		Key:       "peer",
		Title:     "Peer",
		Width:     16,
		BaseWidth: 16,
		Expand:    true,
		Render:    func(c *model.Connection) string { return renderAddrPort(c.PeerAddr, c.PeerPort) },
		SortFunc: func(a, b *model.Connection) bool {
			return a.PeerAddr+a.PeerPort < b.PeerAddr+b.PeerPort
		},
	},
	{
		Key:        "rtt",
		Title:      "RTT",
		Width:      latencyWidth,
		AlignRight: true,
		Render: func(c *model.Connection) string {
			s := fmtLatencyCol(c.RTT)
			if c.RTT == nil {
				return colorize(s, colDim)
			}
			switch {
			case *c.RTT > 200:
				return colorize(s, colRTTHi)
			case *c.RTT > 50:
				return colorize(s, colRTTMid)
			default:
				return colorize(s, colRTTOk)
			}
		},
		SortFunc: func(a, b *model.Connection) bool {
			if a.RTT == nil && b.RTT == nil {
				return false
			}
			if a.RTT == nil {
				return true
			}
			if b.RTT == nil {
				return false
			}
			return *a.RTT < *b.RTT
		},
	},
	{
		Key:   "sq",
		Title: "SQ",
		Width: 5,
		Render: func(c *model.Connection) string {
			s := fmtNumRaw(c.SendQ)
			if c.SendQ == nil || *c.SendQ == 0 {
				return colorize(s, colDim)
			}
			return colorize(s, colQ)
		},
		SortFunc: func(a, b *model.Connection) bool {
			if a.SendQ == nil && b.SendQ == nil {
				return false
			}
			if a.SendQ == nil {
				return true
			}
			if b.SendQ == nil {
				return false
			}
			return *a.SendQ < *b.SendQ
		},
	},
	{
		Key:   "rq",
		Title: "RQ",
		Width: 5,
		Render: func(c *model.Connection) string {
			s := fmtNumRaw(c.RecvQ)
			if c.RecvQ == nil || *c.RecvQ == 0 {
				return colorize(s, colDim)
			}
			return colorize(s, colQ)
		},
		SortFunc: func(a, b *model.Connection) bool {
			if a.RecvQ == nil && b.RecvQ == nil {
				return false
			}
			if a.RecvQ == nil {
				return true
			}
			if b.RecvQ == nil {
				return false
			}
			return *a.RecvQ < *b.RecvQ
		},
	},
	{
		Key:        "tx",
		Title:      "TX",
		Width:      rateWidth,
		AlignRight: true,
		Render: func(c *model.Connection) string {
			s := fmtRateCol(c.DeltaBytesSent)
			if c.DeltaBytesSent == nil || *c.DeltaBytesSent == 0 {
				return colorize(s, colDim)
			}
			return colorize(s, colTX)
		},
		SortFunc: func(a, b *model.Connection) bool {
			if a.DeltaBytesSent == nil && b.DeltaBytesSent == nil {
				return false
			}
			if a.DeltaBytesSent == nil {
				return true
			}
			if b.DeltaBytesSent == nil {
				return false
			}
			return *a.DeltaBytesSent < *b.DeltaBytesSent
		},
	},
	{
		Key:        "rx",
		Title:      "RX",
		Width:      rateWidth,
		AlignRight: true,
		Render: func(c *model.Connection) string {
			s := fmtRateCol(c.DeltaBytesReceived)
			if c.DeltaBytesReceived == nil || *c.DeltaBytesReceived == 0 {
				return colorize(s, colDim)
			}
			return colorize(s, colRX)
		},
		SortFunc: func(a, b *model.Connection) bool {
			if a.DeltaBytesReceived == nil && b.DeltaBytesReceived == nil {
				return false
			}
			if a.DeltaBytesReceived == nil {
				return true
			}
			if b.DeltaBytesReceived == nil {
				return false
			}
			return *a.DeltaBytesReceived < *b.DeltaBytesReceived
		},
	},
	{
		Key:   "retrans",
		Title: "Retr",
		Width: 6,
		Render: func(c *model.Connection) string {
			s := fmtNumRaw(c.Retrans)
			if c.Retrans == nil || *c.Retrans == 0 {
				return colorize(s, colDim)
			}
			return colorize(s, colRetrans)
		},
		SortFunc: func(a, b *model.Connection) bool {
			if a.Retrans == nil && b.Retrans == nil {
				return false
			}
			if a.Retrans == nil {
				return true
			}
			if b.Retrans == nil {
				return false
			}
			return *a.Retrans < *b.Retrans
		},
	},
	{
		Key:   "ka",
		Title: "KA",
		Width: 7,
		Render: func(c *model.Connection) string {
			s := fmtKeepalive(c)
			if s == "-" {
				return colorize(s, colDim)
			}
			return colorize(s, colKA)
		},
		SortFunc: func(a, b *model.Connection) bool {
			av := keepaliveSeconds(a)
			bv := keepaliveSeconds(b)
			if av < 0 && bv < 0 {
				return false
			}
			if av < 0 {
				return false
			}
			if bv < 0 {
				return true
			}
			return av < bv
		},
	},
	{
		Key:       "process",
		Title:     "Process",
		Width:     18,
		BaseWidth: 18,
		Expand:    true,
		Render: func(c *model.Connection) string {
			if c.Process == nil {
				return colorize("-", colDim)
			}
			s := colorize(*c.Process, colProc)
			if c.PID != nil {
				s += colorize(fmt.Sprintf(" (%d)", *c.PID), colPID)
			}
			return s
		},
		SortFunc: func(a, b *model.Connection) bool {
			aV := ""
			bV := ""
			if a.Process != nil {
				aV = *a.Process
			}
			if b.Process != nil {
				bV = *b.Process
			}
			return aV < bV
		},
	},
}

// sortCycle defines the order in which [h] cycles through sort modes.
var sortCycle = []struct {
	key string
	dir SortDir
}{
	{"proto", SortAsc},
	{"state", SortAsc},
	{"state", SortDesc},
	{"local", SortAsc},
	{"local", SortDesc},
	{"peer", SortAsc},
	{"peer", SortDesc},
	{"process", SortAsc},
	{"process", SortDesc},
	{"rtt", SortDesc},
	{"sq", SortDesc},
	{"rq", SortDesc},
	{"tx", SortDesc},
	{"rx", SortDesc},
	{"retrans", SortDesc},
	{"ka", SortAsc},
}

// TableModel holds the state for the connection table.
type TableModel struct {
	conns        []*model.Connection
	filter       *Filter
	sortKey      string
	sortDir      SortDir
	sortCycleIdx int
	cursor       int
	page         int
	pageSize     int
	columns      []TableColumn
	width        int
	cachedConns  []*model.Connection
	// selKey is the ConnKey of the highlighted row. The cursor is positional,
	// but rows re-sort on every poll, so the selection is re-located by key
	// whenever the data or filter changes; otherwise the highlight would jump
	// to whatever connection happens to land at the same index.
	selKey string
}

func NewTableModel(filter *Filter, pageSize int) *TableModel {
	return &TableModel{
		filter:       filter,
		sortKey:      sortCycle[0].key,
		sortDir:      sortCycle[0].dir,
		sortCycleIdx: 0,
		pageSize:     pageSize,
		columns:      defaultColumns,
	}
}

// SetConnections updates the connection list, keeping the selected connection
// highlighted if it is still present.
func (t *TableModel) SetConnections(conns []*model.Connection) {
	t.conns = conns
	t.cachedConns = nil
	t.reselect()
}

// tableChromeLines is the number of lines RenderBody/View spend on things other
// than data rows: the column header, the separator rule, and the blank line +
// signal-badge line shown under the table for the selected row.
const tableChromeLines = 4

// SetSize updates the table dimensions. height is the full content height
// available to the table; rows per page is that minus the header, separator
// and signals lines. Column widths are computed per-frame in RenderBody from
// the visible content, so only the overall budget is stored here. The absolute
// cursor position is preserved across a page-size change.
func (t *TableModel) SetSize(width, height int) {
	pos := t.page*t.pageSize + t.cursor
	t.width = width
	t.pageSize = height - tableChromeLines
	if t.pageSize < 1 {
		t.pageSize = 1
	}
	t.page = pos / t.pageSize
	t.cursor = pos % t.pageSize
}

// setPos moves the cursor to absolute index pos and records the selection.
func (t *TableModel) setPos(pos int, filtered []*model.Connection) {
	t.page = pos / t.pageSize
	t.cursor = pos % t.pageSize
	if pos >= 0 && pos < len(filtered) {
		t.selKey = filtered[pos].ConnKey()
	}
}

// syncSelKey records the connection currently under the cursor.
func (t *TableModel) syncSelKey() {
	if c := t.GetSelected(); c != nil {
		t.selKey = c.ConnKey()
	}
}

// reselect re-locates the selected connection after the row set changed (new
// poll, filter edit). If it's gone, the cursor stays at the same absolute
// position, clamped to the new length, and selects whatever is there.
func (t *TableModel) reselect() {
	filtered := t.getFiltered()
	if len(filtered) == 0 {
		t.page, t.cursor = 0, 0
		return
	}
	if t.selKey != "" {
		for i, c := range filtered {
			if c.ConnKey() == t.selKey {
				t.setPos(i, filtered)
				return
			}
		}
	}
	pos := t.page*t.pageSize + t.cursor
	if pos >= len(filtered) {
		pos = len(filtered) - 1
	}
	t.setPos(pos, filtered)
}

// addrPortWidth returns the display width of "addr:port" (IPv6 addresses are
// bracketed), used to size the address columns to their content.
func addrPortWidth(addr, port string) int {
	w := len(addr) + 1 + len(port)
	if strings.Count(addr, ":") >= 2 {
		w += 2 // brackets
	}
	return w
}

// naturalWidth returns the display width an unconstrained cell would occupy.
func (t *TableModel) naturalWidth(col TableColumn, c *model.Connection) int {
	switch col.Key {
	case "local":
		return addrPortWidth(displayAddr(c.LocalAddr), c.LocalPort)
	case "peer":
		return addrPortWidth(displayAddr(c.PeerAddr), c.PeerPort)
	default:
		return ansi.StringWidth(col.Render(c))
	}
}

// computeWidths returns the rendered width of each column. Fixed columns keep
// their configured width; expandable columns grow to fit their widest visible
// value (so there's no dead whitespace) and only shrink toward BaseWidth when
// the total would overflow the terminal.
func (t *TableModel) computeWidths(visible []*model.Connection) []int {
	widths := make([]int, len(t.columns))
	for i, col := range t.columns {
		if !col.Expand {
			widths[i] = col.Width
			continue
		}
		w := col.BaseWidth
		if tw := titleWidth(col, t.sortKey); tw > w {
			w = tw
		}
		for _, c := range visible {
			if cw := t.naturalWidth(col, c); cw > w {
				w = cw
			}
		}
		widths[i] = w
	}

	total := colGap * (len(t.columns) - 1)
	for _, w := range widths {
		total += w
	}

	// Shrink expandable columns if the row would overflow the terminal width,
	// first down to BaseWidth, then below it as a last resort.
	for _, floor := range []func(TableColumn) int{
		func(c TableColumn) int { return c.BaseWidth },
		func(TableColumn) int { return minColWidth },
	} {
		for total > t.width && t.width > 0 {
			reduced := false
			for i, col := range t.columns {
				if total <= t.width {
					break
				}
				if col.Expand && widths[i] > floor(col) {
					widths[i]--
					total--
					reduced = true
				}
			}
			if !reduced {
				break
			}
		}
	}

	return widths
}

// titleWidth is the display width of a column header including its sort arrow.
func titleWidth(col TableColumn, sortKey string) int {
	w := lipgloss.Width(col.Title)
	if col.Key == sortKey {
		w++ // sort arrow
	}
	return w
}

// GetSelected returns the currently selected connection.
func (t *TableModel) GetSelected() *model.Connection {
	filtered := t.getFiltered()
	idx := t.page*t.pageSize + t.cursor
	if idx < 0 || idx >= len(filtered) {
		return nil
	}
	return filtered[idx]
}

// SetCursor sets the absolute cursor position.
func (t *TableModel) SetCursor(pos int) {
	filtered := t.getFiltered()
	if len(filtered) == 0 {
		t.page = 0
		t.cursor = 0
		return
	}
	if pos < 0 {
		pos = 0
	}
	if pos >= len(filtered) {
		pos = len(filtered) - 1
	}
	t.setPos(pos, filtered)
}

// Next moves cursor down.
func (t *TableModel) Next() {
	filtered := t.getFiltered()
	if len(filtered) == 0 {
		return
	}
	// Check if we're at the very last item
	absPos := t.page*t.pageSize + t.cursor
	if absPos >= len(filtered)-1 {
		return // at the end
	}
	if t.cursor < t.pageSize-1 {
		t.cursor++
	} else {
		t.page++
		t.cursor = 0
	}
	t.syncSelKey()
}

// Prev moves cursor up.
func (t *TableModel) Prev() {
	if t.cursor > 0 {
		t.cursor--
	} else if t.page > 0 {
		t.page--
		t.cursor = t.pageSize - 1
	}
	t.syncSelKey()
}

// First moves to first item.
func (t *TableModel) First() {
	t.page = 0
	t.cursor = 0
	t.syncSelKey()
}

// Last moves to last item.
func (t *TableModel) Last() {
	filtered := t.getFiltered()
	if len(filtered) == 0 {
		return
	}
	t.SetCursor(len(filtered) - 1)
}

// CycleSort cycles through the predefined sort order: state asc/desc, local asc/desc, peer asc/desc, process asc/desc.
func (t *TableModel) CycleSort() {
	t.sortCycleIdx = (t.sortCycleIdx + 1) % len(sortCycle)
	t.sortKey = sortCycle[t.sortCycleIdx].key
	t.sortDir = sortCycle[t.sortCycleIdx].dir
	t.cachedConns = nil
	t.reselect() // keep the selected connection; it just moves to its new rank
}

// InvalidateCache marks the cached results as stale (e.g. after the filter
// changed) and re-locates the selected connection in the new row set.
func (t *TableModel) InvalidateCache() {
	t.cachedConns = nil
	t.reselect()
}

func (t *TableModel) getFiltered() []*model.Connection {
	if t.cachedConns != nil {
		return t.cachedConns
	}
	if t.conns == nil {
		return nil
	}
	var filtered []*model.Connection
	for _, c := range t.conns {
		if t.filter.Matches(c) {
			filtered = append(filtered, c)
		}
	}

	sort.SliceStable(filtered, func(i, j int) bool {
		for _, col := range t.columns {
			if col.Key == t.sortKey && col.SortFunc != nil {
				if t.sortDir == SortDesc {
					// Reverse by swapping operands, not negating: negation makes
					// equal elements compare true both ways, which violates the
					// strict-weak-ordering contract sort.SliceStable requires.
					return col.SortFunc(filtered[j], filtered[i])
				}
				return col.SortFunc(filtered[i], filtered[j])
			}
		}
		return false
	})

	t.cachedConns = filtered
	return filtered
}

func (t *TableModel) getVisible() []*model.Connection {
	filtered := t.getFiltered()
	start := t.page * t.pageSize
	end := start + t.pageSize
	if end > len(filtered) {
		end = len(filtered)
	}
	if start >= len(filtered) {
		return nil
	}
	return filtered[start:end]
}

// RenderBody renders the table body (header + separator + rows) without footer.
func (t *TableModel) RenderBody() string {
	visible := t.getVisible()
	if len(visible) == 0 {
		return "  No connections"
	}

	widths := t.computeWidths(visible)
	last := len(t.columns) - 1

	// renderWidth is a column's content width plus its trailing gutter (every
	// column except the last). Padding the gutter inside the cell's style means
	// the selected-row background spans the gutter too, giving a solid bar.
	renderWidth := func(j int) int {
		if j < last {
			return widths[j] + colGap
		}
		return widths[j]
	}

	var b strings.Builder

	// Header
	var headerParts []string
	for i, col := range t.columns {
		title := col.Title
		if col.Key == t.sortKey {
			if t.sortDir == SortDesc {
				title += "↓"
			} else {
				title += "↑"
			}
		}
		headerParts = append(headerParts, renderCell(title, widths[i], renderWidth(i), true, false, col.AlignRight))
	}
	b.WriteString(strings.Join(headerParts, "") + "\n")

	// Separator: one continuous rule spanning the full row width.
	totalWidth := colGap * last
	for _, w := range widths {
		totalWidth += w
	}
	b.WriteString(lipgloss.NewStyle().Foreground(lipgloss.Color("#555")).Render(strings.Repeat("─", totalWidth)) + "\n")

	// Rows
	for i, c := range visible {
		var rowParts []string
		for j, col := range t.columns {
			var val string
			switch col.Key {
			case "local":
				val = shortenAddrPort(displayAddr(c.LocalAddr), c.LocalPort, widths[j])
			case "peer":
				val = shortenAddrPort(displayAddr(c.PeerAddr), c.PeerPort, widths[j])
			default:
				val = col.Render(c)
			}
			rowParts = append(rowParts, renderCell(val, widths[j], renderWidth(j), false, i == t.cursor, col.AlignRight))
		}
		b.WriteString(strings.Join(rowParts, "") + "\n")
	}

	return b.String()
}

// RenderFooter renders the table status bar.
func (t *TableModel) RenderFooter() string {
	filtered := t.getFiltered()
	total := len(filtered)
	pos := t.page*t.pageSize + t.cursor + 1
	dir := "↑"
	if t.sortDir == SortDesc {
		dir = "↓"
	}
	sortLabel := strings.ToLower(t.sortKey) + dir
	footer := fmt.Sprintf("  %d/%d  (page %d)  sort: %s  [h] cycle  [j/k] nav  [g/G] first/last  [Enter] detail  [/] filter  [?] help",
		pos, total, t.page+1, sortLabel)
	return lipgloss.NewStyle().Foreground(lipgloss.Color("#666")).Render(footer)
}

// GetFilteredCount returns the number of filtered connections.
func (t *TableModel) GetFilteredCount() int {
	return len(t.getFiltered())
}

// GetSignalsForSelected returns signals for the currently selected connection.
func (t *TableModel) GetSignalsForSelected() []model.Signal {
	c := t.GetSelected()
	if c == nil {
		return nil
	}
	return c.Signals
}

// shortenAddrPort renders "addr:port" within max display columns. The port is
// preserved (it's usually the more useful identifier); the address is
// ellipsized from the right with "…" if needed. IPv6 addresses are bracketed
// so the trailing ":port" is unambiguous.
func shortenAddrPort(addr, port string, max int) string {
	if max <= 0 {
		return ""
	}
	isV6 := strings.Count(addr, ":") >= 2
	open, close := "", ""
	if isV6 {
		open, close = "[", "]"
	}
	full := open + addr + close + ":" + port
	addrPart := open + addr + close
	if utf8.RuneCountInString(full) <= max {
		return colorize(addrPart+":", colAddr) + colorize(port, colPort)
	}
	suffix := close + ":" + port
	budget := max - utf8.RuneCountInString(suffix) - 1 // 1 for the ellipsis
	if budget < 1 {
		return truncate(full, max)
	}
	prefix := open + addr
	r := []rune(prefix)
	if len(r) > budget {
		r = r[:budget]
	}
	return colorize(string(r)+"…"+close+":", colAddr) + colorize(port, colPort)
}

var (
	selBg = lipgloss.Color("#444")
	selFg = lipgloss.Color("#fff")
)

// renderCell lays out one table cell. The content is first truncated (ANSI-aware,
// so color codes are preserved and never counted) to contentW so it can never
// wrap, then lipgloss pads it out to renderW. Letting lipgloss do the padding is
// what makes the selection background span the padding and trailing gutter,
// producing a solid highlight bar rather than highlighting only the glyphs.
func renderCell(content string, contentW, renderW int, bold, selected, right bool) string {
	if renderW <= 0 {
		return ""
	}
	content = ansi.Truncate(content, contentW, "…")
	if w := ansi.StringWidth(content); right && w < contentW {
		// Within the column's own width, so the gap after it stays.
		content = strings.Repeat(" ", contentW-w) + content
	}
	style := lipgloss.NewStyle().Width(renderW).MaxWidth(renderW).Bold(bold)
	if selected {
		// colorize emits a full SGR reset between segments (e.g. between an
		// address and its port), which would clear the background mid-cell.
		// Re-apply the background after every inner reset so the highlight
		// stays solid across the whole cell.
		content = reapplyBackground(content, selectionBgSeq())
		style = style.Background(selBg).Foreground(selFg)
	}
	return style.Render(content)
}

// selectionBgSeq returns the SGR sequence that sets the selected-row background
// in the active color profile (e.g. "\x1b[48;5;59m"), or "" if color is off.
func selectionBgSeq() string {
	seq := lipgloss.DefaultRenderer().ColorProfile().Color(string(selBg)).Sequence(true)
	if seq == "" {
		return ""
	}
	return "\x1b[" + seq + "m"
}

// reapplyBackground re-injects bg immediately after every SGR reset in s, so a
// background set around s survives the resets that colorize embeds.
func reapplyBackground(s, bg string) string {
	if bg == "" || !strings.Contains(s, "\x1b[") {
		return s
	}
	s = strings.ReplaceAll(s, "\x1b[0m", "\x1b[0m"+bg)
	s = strings.ReplaceAll(s, "\x1b[m", "\x1b[m"+bg)
	return s
}

func truncate(s string, max int) string {
	if max <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max-1]) + "…"
}
