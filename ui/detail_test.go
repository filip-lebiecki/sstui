package ui

import (
	"strconv"
	"strings"
	"testing"

	"sstui/model"
	"sstui/poller"

	"github.com/charmbracelet/x/ansi"
)

// TestDetailInboundOOORatio: the Inbound section reports out-of-order
// arrivals against data segments received, per poll and lifetime.
func TestDetailInboundOOORatio(t *testing.T) {
	i := func(v int) *int { return &v }
	c := &model.Connection{Protocol: "tcp", State: "ESTAB",
		LocalAddr: "10.0.0.1", LocalPort: "443", PeerAddr: "10.0.0.2", PeerPort: "51000",
		CWnd:       i(10),
		RcvOOOPack: i(30), DataSegsIn: i(1000), DeltaRcvOOOPack: i(5), DeltaDataSegsIn: i(100)}
	out := ansi.Strip(RenderDetail(c, false, poller.NewBuffer(), 140, 60))
	for _, want := range []string{"Inbound (receiver side)", "5.00% poll · 3.00% life", "loss (or reordering) on the peer → here path"} {
		if !strings.Contains(out, want) {
			t.Errorf("detail missing %q:\n%s", want, out)
		}
	}
}

// TestDetailDeliveredCE: the ECN row appears only once the peer has echoed
// congestion marks.
func TestDetailDeliveredCE(t *testing.T) {
	i := func(v int) *int { return &v }
	c := &model.Connection{Protocol: "tcp", State: "ESTAB",
		LocalAddr: "10.0.0.1", LocalPort: "443", PeerAddr: "10.0.0.2", PeerPort: "51000",
		CWnd: i(10), Delivered: i(500), DeliveredCE: i(0)}
	if out := ansi.Strip(RenderDetail(c, false, poller.NewBuffer(), 140, 60)); strings.Contains(out, "Delivered CE") {
		t.Errorf("Delivered CE row should be hidden while 0")
	}
	c.DeliveredCE = i(12)
	if out := ansi.Strip(RenderDetail(c, false, poller.NewBuffer(), 140, 60)); !strings.Contains(out, "Delivered CE") {
		t.Errorf("Delivered CE row missing once non-zero:\n%s", out)
	}
}

func TestDetailInboundHiddenForUDP(t *testing.T) {
	c := &model.Connection{Protocol: "udp", State: "UDP_ESTAB", LocalAddr: "10.0.0.1", LocalPort: "53", PeerAddr: "10.0.0.2", PeerPort: "5353"}
	if out := ansi.Strip(RenderDetail(c, false, poller.NewBuffer(), 140, 60)); strings.Contains(out, "Inbound") {
		t.Errorf("UDP sockets have no TCP inbound counters; section should be hidden")
	}
}

func TestOOORatio(t *testing.T) {
	i := func(v int) *int { return &v }
	if r, ok := oooRatio(i(3), i(300)); !ok || r != 0.01 {
		t.Errorf("3/300 = %v, %v; want 0.01", r, ok)
	}
	if _, ok := oooRatio(i(3), i(0)); ok {
		t.Errorf("no data segments received: ratio is undefined")
	}
	if _, ok := oooRatio(nil, i(10)); ok {
		t.Errorf("unknown OOO count: ratio is undefined")
	}
}

// TestSocketSendBufferQueued: a TCP send buffer's fill is what's queued in
// it (skmem w), checked against tb; t is only what the device holds, near 0
// with a full buffer (the demo's uploader: t 0, w 1.5 MB of a 1.6 MB tb).
// UDP's queue is t.
func TestSocketSendBufferQueued(t *testing.T) {
	i := func(v int) *int { return &v }
	tcp := &model.Connection{Protocol: "tcp", State: "ESTAB", SkmemT: i(0), SkmemW: i(1_536_000), SkmemTB: i(1_638_400)}
	if out := ansi.Strip(RenderSocket(tcp, false, poller.NewBuffer(), 140, 40)); !strings.Contains(out, "snd buf         :   1.5M / 1.6M") {
		t.Errorf("TCP send buffer should show w / tb:\n%s", out)
	}
	udp := &model.Connection{Protocol: "udp", State: "UNCONN", SkmemT: i(4096), SkmemW: i(0), SkmemTB: i(212_992)}
	if out := ansi.Strip(RenderSocket(udp, false, poller.NewBuffer(), 140, 40)); !strings.Contains(out, "snd buf         :   4.0K / 208.0K") {
		t.Errorf("UDP send buffer should show t / tb:\n%s", out)
	}
}

func fp(v float64) *float64 { return &v }

// TestLatenciesShowTheirUnit: every latency reads in ms with its unit, to
// the microsecond (tcp_info's own resolution) so a loopback round trip
// doesn't read 0, and one the socket doesn't have reads "-", not "-ms".
func TestLatenciesShowTheirUnit(t *testing.T) {
	var rtt TableColumn
	for _, c := range defaultColumns {
		if c.Key == "rtt" {
			rtt = c
		}
	}
	loop := &model.Connection{Protocol: "tcp", State: "ESTAB",
		LocalAddr: "127.0.0.1", LocalPort: "47123", PeerAddr: "127.0.0.1", PeerPort: "42510",
		RTT: fp(0.046), RTTVar: fp(0.019), MinRTT: fp(0.006), RTO: fp(201), ATO: fp(40)}
	if got := ansi.Strip(rtt.Render(loop)); strings.TrimSpace(got) != "0.046ms" {
		t.Errorf("Live RTT cell = %q, want 0.046ms", got)
	}
	if got := ansi.Strip(rtt.Render(&model.Connection{Protocol: "tcp", State: "LISTEN"})); strings.TrimSpace(got) != "-" {
		t.Errorf("Live RTT cell without an RTT = %q, want -", got)
	}
	out := ansi.Strip(RenderDetail(loop, false, poller.NewBuffer(), 140, 60))
	for _, want := range []string{"0.046ms", "0.019ms", "0.006ms", "201.000ms", "40.000ms"} {
		if !strings.Contains(out, want) {
			t.Errorf("Detail misses %q:\n%s", want, out)
		}
	}
	listen := &model.Connection{Protocol: "tcp", State: "LISTEN", LocalAddr: "0.0.0.0", LocalPort: "22",
		PeerAddr: "0.0.0.0", PeerPort: "*"}
	if out := ansi.Strip(RenderDetail(listen, false, poller.NewBuffer(), 140, 60)); strings.Contains(out, "-ms") {
		t.Errorf("Detail shows -ms for latencies a listener doesn't have:\n%s", out)
	}
}

// lineWith returns the first line of out containing s, or "".
func lineWith(out, s string) string {
	for _, l := range strings.Split(out, "\n") {
		if strings.Contains(l, s) {
			return l
		}
	}
	return ""
}

// TestLatenciesAlign: in the Live table and the Detail view, latencies line
// up on their decimal point and unit: right-aligned, always three decimals.
// Left-aligned with a precision that varied with size, 0.017ms, 16.7ms and
// 161ms each had their point somewhere else.
func TestLatenciesAlign(t *testing.T) {
	tm := NewTableModel(&Filter{}, 20)
	tm.SetSize(180, 20)
	var conns []*model.Connection
	for i, rtt := range []float64{0.017, 16.701, 160.831} {
		conns = append(conns, &model.Connection{Protocol: "tcp", State: "ESTAB",
			LocalAddr: "10.0.0.1", LocalPort: strconv.Itoa(40000 + i), PeerAddr: "10.0.0.2", PeerPort: "443", RTT: fp(rtt)})
	}
	tm.SetConnections(conns)
	out := ansi.Strip(tm.RenderBody())
	end := -1
	for _, want := range []string{"0.017ms", "16.701ms", "160.831ms"} {
		line := lineWith(out, want)
		if line == "" {
			t.Fatalf("no Live row shows %s:\n%s", want, out)
		}
		e := strings.Index(line, want) + len(want)
		if end < 0 {
			end = e
		} else if e != end {
			t.Errorf("Live: %s ends at column %d, the others at %d:\n%s", want, e, end, out)
		}
	}
	if h := lineWith(out, "RTT"); strings.Index(h, "RTT")+len("RTT") != end {
		t.Errorf("Live: the RTT header isn't right-aligned over its values:\n%s", out)
	}

	c := &model.Connection{Protocol: "tcp", State: "ESTAB", LocalAddr: "10.0.0.1", LocalPort: "40000",
		PeerAddr: "10.0.0.2", PeerPort: "443", RTT: fp(160.831), RTTVar: fp(0.017), MinRTT: fp(16.701), RTO: fp(361), ATO: fp(40)}
	out = ansi.Strip(RenderDetail(c, false, poller.NewBuffer(), 140, 60))
	end = -1
	for _, want := range []string{"160.831ms", "0.017ms", "16.701ms", "361.000ms", "40.000ms"} {
		line := lineWith(out, want)
		e := strings.Index(line, want) + len(want)
		if end < 0 {
			end = e
		} else if e != end {
			t.Errorf("Detail: %s ends at column %d, the others at %d:\n%s", want, e, end, out)
		}
	}
	if l := lineWith(out, "Rcv RTT"); !strings.Contains(l, "-") || strings.Index(l, "-")+1 != end {
		t.Errorf("Detail: a missing latency should read - aligned with the others:\n%s", out)
	}
}

// TestRateCol: one decimal always, the unit in its own four-character
// field, so every rate is ten characters; a value that would round to
// 1000.0 moves up a unit instead of widening.
func TestRateCol(t *testing.T) {
	for _, tt := range []struct {
		bytesPerSec float64
		want        string
	}{
		{0, "  0.0  B/s"},
		{20, " 20.0  B/s"},
		{999.96, "  1.0 KB/s"},
		{1800, "  1.8 KB/s"},
		{8.4e6, "  8.4 MB/s"},
		{103.5e6, "103.5 MB/s"},
		{999_960_000, "  1.0 GB/s"},
		{2.5e9, "  2.5 GB/s"},
	} {
		if got := rateCol(tt.bytesPerSec); got != tt.want {
			t.Errorf("rateCol(%v) = %q, want %q", tt.bytesPerSec, got, tt.want)
		}
	}
}

// TestRatesAlign: rates in the Live table and the Detail view line up on
// their decimal point and unit, and the Detail view gives every rate in
// bytes per second (pacing, delivery and send reach sstui in bits, as ss
// prints them), so one transfer reads the same in every row.
func TestRatesAlign(t *testing.T) {
	perPoll := func(bytesPerSec float64) *int { return ip(int(bytesPerSec * poller.PollInterval.Seconds())) }
	tm := NewTableModel(&Filter{}, 20)
	tm.SetSize(200, 20)
	rates := []float64{0, 20, 1800, 8.4e6, 103.5e6}
	var conns []*model.Connection
	for i, r := range rates {
		conns = append(conns, &model.Connection{Protocol: "tcp", State: "ESTAB", LocalAddr: "10.0.0.1",
			LocalPort: strconv.Itoa(40000 + i), PeerAddr: "10.0.0.2", PeerPort: "443",
			DeltaBytesSent: perPoll(r), DeltaBytesReceived: perPoll(r)})
	}
	tm.SetConnections(conns)
	out := ansi.Strip(tm.RenderBody())
	want := []string{"  0.0  B/s", " 20.0  B/s", "  1.8 KB/s", "  8.4 MB/s", "103.5 MB/s"}
	txEnd, rxEnd := -1, -1
	for i, w := range want {
		row := lineWith(out, ":"+strconv.Itoa(40000+i))
		tx := strings.Index(row, w)
		rx := strings.LastIndex(row, w)
		if tx < 0 || rx == tx {
			t.Fatalf("row %d should show %q as TX and RX:\n%s", i, w, out)
		}
		if txEnd < 0 {
			txEnd, rxEnd = tx+len(w), rx+len(w)
		} else if tx+len(w) != txEnd || rx+len(w) != rxEnd {
			t.Errorf("row %d: %q ends at %d/%d, the others at %d/%d:\n%s", i, w, tx+len(w), rx+len(w), txEnd, rxEnd, out)
		}
	}

	c := &model.Connection{Protocol: "tcp", State: "ESTAB", LocalAddr: "10.0.0.1", LocalPort: "40000",
		PeerAddr: "10.0.0.2", PeerPort: "443", DeltaBytesSent: perPoll(8.4e6), DeltaBytesReceived: perPoll(20),
		PacingRate: ip(67_200_000), DeliveryRate: ip(160_000), SendBPS: ip(8_000)}
	out = ansi.Strip(RenderDetail(c, false, poller.NewBuffer(), 160, 60))
	end := -1
	for _, r := range []struct{ label, want string }{
		{"TX Rate", "  8.4 MB/s"}, {"RX Rate", " 20.0  B/s"}, {"Pacing Rate", "  8.4 MB/s"},
		{"Delivery Rate", " 20.0 KB/s"}, {"Send (inst)", "  1.0 KB/s"},
	} {
		row := lineWith(out, r.label)
		i := strings.Index(row, r.want)
		if i < 0 {
			t.Errorf("Detail %s should read %q:\n%s", r.label, r.want, out)
			continue
		}
		if end < 0 {
			end = i + len(r.want)
		} else if i+len(r.want) != end {
			t.Errorf("Detail %s ends at %d, the others at %d:\n%s", r.label, i+len(r.want), end, out)
		}
	}
	if strings.Contains(out, "bps") {
		t.Errorf("Detail still shows a rate in bits:\n%s", out)
	}
}
