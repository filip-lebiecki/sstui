package poller

import (
	"testing"
	"time"
	"unsafe"

	"sstui/classifier"
	"sstui/model"
)

// TestSetInterval verifies the poll cadence override also updates the
// classifier's notion of the interval, and that a non-positive value is ignored.
func TestSetInterval(t *testing.T) {
	origInterval := PollInterval
	origMS := classifier.PollIntervalMS
	defer func() {
		PollInterval = origInterval
		classifier.PollIntervalMS = origMS
	}()

	SetInterval(500 * time.Millisecond)
	if PollInterval != 500*time.Millisecond {
		t.Errorf("PollInterval = %s, want 500ms", PollInterval)
	}
	if classifier.PollIntervalMS != 500 {
		t.Errorf("classifier.PollIntervalMS = %v, want 500", classifier.PollIntervalMS)
	}

	SetInterval(-1) // ignored
	if PollInterval != 500*time.Millisecond {
		t.Errorf("non-positive interval should be ignored, got %s", PollInterval)
	}
}

// TestBufferCompactsDemotedSnapshots verifies item 6: once a snapshot is no
// longer the latest, its connections are slimmed to the history-relevant
// fields (freeing the rest), while the latest snapshot stays full and Lookup
// still resolves.
func TestBufferCompactsDemotedSnapshots(t *testing.T) {
	buf := NewBuffer()
	inode := "999"
	mk := func() []*model.Connection {
		bsent := 12345 // fresh heavy field per snapshot
		rtt := 7.5
		return []*model.Connection{{
			Protocol: "tcp", State: "ESTAB",
			LocalAddr: "1.1.1.1", LocalPort: "1",
			PeerAddr: "2.2.2.2", PeerPort: "2",
			Inode:     &inode,
			BytesSent: &bsent, // heavy: dropped from history
			RTT:       &rtt,   // kept: read by sparklines/overview
		}}
	}

	buf.AddSnapshot(mk()) // snapshot 0 — latest, full
	buf.AddSnapshot(mk()) // snapshot 1 — latest; snapshot 0 demoted -> compacted

	all := buf.GetAll()
	if len(all) != 2 {
		t.Fatalf("got %d snapshots, want 2", len(all))
	}
	demoted, latest := all[0], all[1]

	if demoted.Full() {
		t.Errorf("demoted snapshot should have dropped its full-detail Conns")
	}
	dc := demoted.Connections()[0]
	if dc.BytesSent != nil {
		t.Errorf("demoted snapshot should have dropped BytesSent")
	}
	if v := dc.RTT; v == nil || *v != 7.5 {
		t.Errorf("demoted snapshot should keep RTT, got %v", v)
	}
	if dc.Inode == nil || *dc.Inode != "999" || dc.ConnKey() != latest.Conns[0].ConnKey() {
		t.Errorf("materialized connection should keep its identity, got key %q", dc.ConnKey())
	}
	if demoted.Lookup(dc.ConnKey()) == nil || demoted.LookupSample(dc.ConnKey()) == nil {
		t.Errorf("Lookup must still resolve after demotion")
	}
	if latest.Conns[0].BytesSent == nil {
		t.Errorf("latest snapshot must remain full (BytesSent present)")
	}
}

// TestLookupRecent verifies that a key still resolves after the connection
// drops out of the latest snapshot (so closed connections stay inspectable),
// and that the most recent occurrence wins when the key appears more than once.
func TestLookupRecent(t *testing.T) {
	buf := NewBuffer()
	inode := "42"
	mk := func(rtt float64) []*model.Connection {
		r := rtt
		return []*model.Connection{{
			Protocol: "tcp", State: "ESTAB",
			LocalAddr: "1.1.1.1", LocalPort: "1",
			PeerAddr: "2.2.2.2", PeerPort: "2",
			Inode: &inode, RTT: &r,
		}}
	}
	buf.AddSnapshot(mk(1.0)) // connection present
	buf.AddSnapshot(mk(2.0)) // present again, newer RTT
	k := buf.GetLatest().Conns[0].ConnKey()

	// Most recent occurrence wins.
	if c := buf.LookupRecent(k); c == nil || c.RTT == nil || *c.RTT != 2.0 {
		t.Fatalf("LookupRecent should return newest occurrence (RTT 2.0), got %v", c)
	}

	// Connection disappears from the latest snapshot but stays in history.
	buf.AddSnapshot(nil)
	if buf.GetLatest().Lookup(k) != nil {
		t.Fatalf("precondition: key should be absent from latest snapshot")
	}
	if c := buf.LookupRecent(k); c == nil {
		t.Errorf("LookupRecent should still find a closed connection in history")
	}

	if buf.LookupRecent("nonexistent|key") != nil {
		t.Errorf("LookupRecent should return nil for an unknown key")
	}
}

// TestSnapshotFromEnd verifies the scrub accessor maps offsets to the right
// snapshot newest-first and rejects out-of-range offsets.
func TestSnapshotFromEnd(t *testing.T) {
	buf := NewBuffer()
	mk := func(addr string) []*model.Connection {
		return []*model.Connection{{
			Protocol: "tcp", State: "ESTAB",
			LocalAddr: addr, LocalPort: "1", PeerAddr: "2.2.2.2", PeerPort: "2",
		}}
	}
	buf.AddSnapshot(mk("1.1.1.1")) // oldest
	buf.AddSnapshot(mk("2.2.2.2"))
	buf.AddSnapshot(mk("3.3.3.3")) // newest

	if s := buf.SnapshotFromEnd(0); s == nil || s.Connections()[0].LocalAddr != "3.3.3.3" {
		t.Errorf("offset 0 should be newest (3.3.3.3), got %v", s)
	}
	if s := buf.SnapshotFromEnd(2); s == nil || s.Connections()[0].LocalAddr != "1.1.1.1" {
		t.Errorf("offset 2 should be oldest (1.1.1.1), got %v", s)
	}
	if s := buf.SnapshotFromEnd(3); s != nil {
		t.Errorf("offset past the buffer should be nil, got %v", s)
	}
	if s := buf.SnapshotFromEnd(-1); s != nil {
		t.Errorf("negative offset should be nil, got %v", s)
	}
}

// TestFirstLossBurstProducesDelta: a clean connection's previous sample has
// bytes_retrans zero-filled by the parser, so its first loss burst yields a
// delta (and therefore can raise HI_RETRANS) instead of being skipped.
func TestFirstLossBurstProducesDelta(t *testing.T) {
	i := func(v int) *int { return &v }
	ino := "7"
	mk := func(sent, retrans int) []*model.Connection {
		return []*model.Connection{{Protocol: "tcp", State: "ESTAB", Inode: &ino,
			LocalAddr: "1.1.1.1", LocalPort: "1", PeerAddr: "2.2.2.2", PeerPort: "2",
			CWnd: i(10), BytesSent: i(sent), BytesRetrans: i(retrans), BytesReceived: i(0)}}
	}
	buf := NewBuffer()
	buf.AddSnapshot(mk(1000, 0))
	buf.AddSnapshot(mk(11000, 4000))
	c := buf.GetLatest().Conns[0]
	if c.DeltaBytesRetrans == nil || *c.DeltaBytesRetrans != 4000 {
		t.Fatalf("DeltaBytesRetrans = %v, want 4000", c.DeltaBytesRetrans)
	}
	found := false
	for _, s := range c.Signals {
		found = found || s.Type == model.SignalHighRetransRate
	}
	if !found {
		t.Errorf("40%% retransmit rate on first loss burst should raise HI_RETRANS")
	}
}

// TestECNCutRaisesCWndDrop: delivered_ce growth becomes a per-poll delta, and
// a cwnd cut it explains raises CWND_DROP with no retransmits at all.
func TestECNCutRaisesCWndDrop(t *testing.T) {
	i := func(v int) *int { return &v }
	ino := "7"
	mk := func(cwnd, ce int) []*model.Connection {
		return []*model.Connection{{Protocol: "tcp", State: "ESTAB", Inode: &ino,
			LocalAddr: "1.1.1.1", LocalPort: "1", PeerAddr: "2.2.2.2", PeerPort: "2",
			CWnd: i(cwnd), BytesSent: i(1000), BytesRetrans: i(0), Delivered: i(500), DeliveredCE: i(ce)}}
	}
	buf := NewBuffer()
	buf.AddSnapshot(mk(100, 3))
	buf.AddSnapshot(mk(40, 15))
	c := buf.GetLatest().Conns[0]
	if c.DeltaDeliveredCE == nil || *c.DeltaDeliveredCE != 12 {
		t.Fatalf("DeltaDeliveredCE = %v, want 12", c.DeltaDeliveredCE)
	}
	var got any
	for _, s := range c.Signals {
		if s.Type == model.SignalCWndCollapse {
			got = s.Value
		}
	}
	if got != "100→40 after ECN marks" {
		t.Errorf("CWND_DROP value = %v, want \"100→40 after ECN marks\"", got)
	}
}

// TestPrevSkmemRBCarried: the previous poll's receive buffer reaches the
// classifier, which can't blame a drop on memory when the buffer it happened
// in was smaller than the one the poll sees (an app raising SO_RCVBUF).
func TestPrevSkmemRBCarried(t *testing.T) {
	i := func(v int) *int { return &v }
	ino := "7"
	mk := func(rb int) []*model.Connection {
		return []*model.Connection{{Protocol: "tcp", State: "ESTAB", Inode: &ino,
			LocalAddr: "1.1.1.1", LocalPort: "1", PeerAddr: "2.2.2.2", PeerPort: "2",
			SkmemR: i(0), SkmemRB: i(rb)}}
	}
	buf := NewBuffer()
	buf.AddSnapshot(mk(2304))
	buf.AddSnapshot(mk(8_388_608))
	if c := buf.GetLatest().Conns[0]; c.PrevSkmemRB == nil || *c.PrevSkmemRB != 2304 {
		t.Fatalf("PrevSkmemRB = %v, want 2304", c.PrevSkmemRB)
	}
}

// TestSampleRoundTrip: every field the history views read must survive
// newSample -> Conn. Adding a history field means extending newSample, Conn
// and this test together.
func TestSampleRoundTrip(t *testing.T) {
	i := func(v int) *int { return &v }
	str := func(v string) *string { return &v }
	rtt := 12.5
	sig := []model.Signal{{Type: model.SignalRTTSpike, Severity: 1, Value: 6.2}}
	c := &model.Connection{
		Protocol: "tcp", State: "ESTAB",
		LocalAddr: "10.0.0.1", LocalPort: "443", PeerAddr: "10.0.0.2", PeerPort: "51000",
		Inode: str("99"), Process: str("nginx"), PID: i(42),
		TimerType: str("keepalive"), TimerDur: str("1min49sec"),
		RTT: &rtt, RecvQ: i(1), SendQ: i(2), CWnd: i(30), Unacked: i(4), Retrans: i(5),
		DeltaBytesSent: i(1000), DeltaBytesReceived: i(2000),
		Signals: sig,
	}
	ts := time.Unix(1700000000, 0)
	got := func() *model.Connection { s := newSample(c, c.Signals); return s.Conn(ts) }()

	ptrs := func(c *model.Connection) []any {
		d := func(p *int) any {
			if p == nil {
				return nil
			}
			return *p
		}
		ds := func(p *string) any {
			if p == nil {
				return nil
			}
			return *p
		}
		df := func(p *float64) any {
			if p == nil {
				return nil
			}
			return *p
		}
		return []any{c.Protocol, c.State, c.LocalAddr, c.LocalPort, c.PeerAddr, c.PeerPort,
			ds(c.Inode), ds(c.Process), d(c.PID), ds(c.TimerType), df(c.RTT),
			d(c.RecvQ), d(c.SendQ), d(c.CWnd), d(c.Unacked), d(c.Retrans),
			d(c.DeltaBytesSent), d(c.DeltaBytesReceived), c.ConnKey(), len(c.Signals)}
	}
	want, have := ptrs(c), ptrs(got)
	for k := range want {
		if want[k] != have[k] {
			t.Errorf("field #%d: want %v, got %v", k, want[k], have[k])
		}
	}
	if ms, _ := model.ParseSSDuration(*got.TimerDur); ms != 109000 {
		t.Errorf("timer duration round-trip: got %q (%vms), want 109000ms", *got.TimerDur, ms)
	}
	if !got.Timestamp.Equal(ts) {
		t.Errorf("timestamp = %v, want %v", got.Timestamp, ts)
	}
}

// TestSampleSizeBudget guards the ring buffer's memory footprint: history
// holds ~1500 samples per socket, so every byte here is multiplied.
func TestSampleSizeBudget(t *testing.T) {
	if sz := unsafe.Sizeof(Sample{}); sz > 104 {
		t.Errorf("Sample is %d bytes; budget is 104 — keep history fields compact", sz)
	}
}

// TestAdvanceSendSlots: polls that sent data fill slots of at least 2 s,
// trickles don't count, slots age out of the window, and the previous
// snapshot's slots are never modified.
func TestAdvanceSendSlots(t *testing.T) {
	i := func(v int) *int { return &v }
	f := func(v float64) *float64 { return &v }
	t0 := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	SetInterval(500 * time.Millisecond)
	defer SetInterval(2 * time.Second)

	prev := &model.Connection{Timestamp: t0}
	poll := func(n int, sent, retr int) *model.Connection {
		cur := &model.Connection{Timestamp: t0.Add(time.Duration(n) * 500 * time.Millisecond),
			DeltaBytesSent: i(sent), DeltaBytesRetrans: i(retr), DeltaReordSeen: i(retr / 1448), RTT: f(41), MinRTT: f(40)}
		cur.SendSlots = advanceSendSlots(cur, prev)
		prev = cur
		return cur
	}
	early := poll(1, 100_000, 0).SendSlots
	poll(2, 100_000, 1448)
	poll(3, 500, 0) // a trickle: not counted
	c := poll(4, 100_000, 0)
	if len(c.SendSlots) != 1 {
		t.Fatalf("2 s of polls should fill one slot, got %d", len(c.SendSlots))
	}
	s := c.SendSlots[0]
	if s.Sent != 300_000 || s.Retrans != 1448 || s.Reord != 1 || len(s.QueueMS) != 3 || s.QueueMS[0] != 1 {
		t.Errorf("slot = %+v", s)
	}
	if early[0].Sent != 100_000 || len(early[0].QueueMS) != 1 {
		t.Errorf("extending a slot changed the earlier snapshot's copy: %+v", early[0])
	}
	frozen := c.SendSlots
	c = poll(5, 100_000, 0)
	if len(c.SendSlots) != 2 || frozen[0].Sent != 300_000 || len(frozen) != 1 || len(frozen[0].QueueMS) != 3 {
		t.Errorf("the next poll should open a second slot without touching the previous snapshot's: %+v / %+v", c.SendSlots, frozen)
	}
	for n := 6; n <= 40; n++ { // 20 s at 500 ms: the first slots age out of the 12 s window
		c = poll(n, 100_000, 0)
	}
	if first := c.SendSlots[0].Start; c.Timestamp.Sub(first) > SlotWindow() {
		t.Errorf("slot starting %s ago should have aged out of the %s window", c.Timestamp.Sub(first), SlotWindow())
	}
	if old := (&model.Connection{Timestamp: t0}); advanceSendSlots(old, prev) != nil {
		t.Errorf("without delta counters there are no slots")
	}
}

// TestSendSlotsAtTwoSeconds: at sstui's default 2 s interval each poll
// completes a slot even when it lands a few ms early, so the 12 s window
// keeps six slots rather than three of 4 s (the demo's loss finding came and
// went that way).
func TestSendSlotsAtTwoSeconds(t *testing.T) {
	i := func(v int) *int { return &v }
	t0 := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	prev := &model.Connection{Timestamp: t0}
	at := t0
	for n := range 12 {
		at = at.Add(2*time.Second + time.Duration(n%2*20-10)*time.Millisecond) // 1.99 s, 2.01 s, ...
		cur := &model.Connection{Timestamp: at, DeltaBytesSent: i(100_000), DeltaBytesRetrans: i(1448)}
		cur.SendSlots = advanceSendSlots(cur, prev)
		prev = cur
	}
	if len(prev.SendSlots) != 6 {
		t.Errorf("12 s of 2 s polls: want 6 slots, got %d: %+v", len(prev.SendSlots), prev.SendSlots)
	}
}

// TestSetPathMinRTT: each connection gets the lowest min RTT among the
// connections to its peer; a peer with none known gets nothing.
func TestSetPathMinRTT(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	late := &model.Connection{PeerAddr: "10.0.0.2", MinRTT: f(76.4)}
	early := &model.Connection{PeerAddr: "10.0.0.2", MinRTT: f(40.9)}
	other := &model.Connection{PeerAddr: "10.0.0.3", MinRTT: f(90)}
	unknown := &model.Connection{PeerAddr: "10.0.0.4"}
	setPathMinRTT([]*model.Connection{late, early, other, unknown})
	if *late.PathMinRTT != 40.9 || *early.PathMinRTT != 40.9 || *other.PathMinRTT != 90 || unknown.PathMinRTT != nil {
		t.Errorf("path min RTT: late %v early %v other %v unknown %v", *late.PathMinRTT, *early.PathMinRTT, *other.PathMinRTT, unknown.PathMinRTT)
	}
}

// TestSetPathQueues: every connection to a peer gets the queue on its path
// from all their samples, weighted by the data each poll moved (the median
// sending, three quarters receiving, above the path's min RTT), including
// one with no samples of its own; a peer without samples gets nothing.
func TestSetPathQueues(t *testing.T) {
	f := func(v float64) *float64 { return &v }
	recv := func(segs int, rtts ...float64) []model.RecvSlot { return []model.RecvSlot{{Segs: segs, RTTMS: rtts}} }
	send := func(bytes int, q ...float64) []model.SendSlot { return []model.SendSlot{{Sent: bytes, QueueMS: q}} }
	quiet := &model.Connection{PeerAddr: "10.0.0.2", PathMinRTT: f(40), RecvSlots: recv(100, 40, 41), SendSlots: send(1e6, 0, 1)}
	queued := &model.Connection{PeerAddr: "10.0.0.2", PathMinRTT: f(40), RecvSlots: recv(100, 50, 60), SendSlots: send(1e6, 10, 20)}
	idle := &model.Connection{PeerAddr: "10.0.0.2", PathMinRTT: f(40)}
	other := &model.Connection{PeerAddr: "10.0.0.3", PathMinRTT: f(90)}
	setPathQueues([]*model.Connection{quiet, queued, idle, other})
	for _, c := range []*model.Connection{quiet, queued, idle} {
		if c.PathRecvQueueMS == nil || *c.PathRecvQueueMS != 20 {
			t.Errorf("%v: path receive queue %v, want 20 (samples 0, 1, 10, 20)", c.RecvSlots, c.PathRecvQueueMS)
		}
		if c.PathSendQueueMS == nil || *c.PathSendQueueMS != 10 {
			t.Errorf("%v: path send queue %v, want 10 (samples 0, 1, 10, 20)", c.SendSlots, c.PathSendQueueMS)
		}
	}
	if other.PathRecvQueueMS != nil || other.PathSendQueueMS != nil {
		t.Errorf("a peer without samples: receive %v, send %v, want nil", other.PathRecvQueueMS, other.PathSendQueueMS)
	}

	// A bulk transfer with no queue beside ten chatty connections whose
	// RTT a delayed ACK inflates: the bulk transfer's data decides.
	bulk := &model.Connection{PeerAddr: "10.0.0.2", SendSlots: send(10e6, 0, 1, 0, 1)}
	conns := []*model.Connection{bulk}
	for range 10 {
		conns = append(conns, &model.Connection{PeerAddr: "10.0.0.2", SendSlots: send(20_000, 40, 40, 40, 40)})
	}
	setPathQueues(conns)
	if q := bulk.PathSendQueueMS; q == nil || *q > 1 {
		t.Errorf("chatty connections outvoted a bulk transfer: path send queue %v, want at most 1", q)
	}
}

// TestAdvanceRecvSlots: receiving fills slots the same way; each poll keeps
// its rcv_rtt, recorded only when timestamps make it a real sample.
func TestAdvanceRecvSlots(t *testing.T) {
	i := func(v int) *int { return &v }
	f := func(v float64) *float64 { return &v }
	t0 := time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC)
	SetInterval(500 * time.Millisecond)
	defer SetInterval(2 * time.Second)

	prev := &model.Connection{Timestamp: t0}
	poll := func(n, recv int, ts bool) *model.Connection {
		cur := &model.Connection{Timestamp: t0.Add(time.Duration(n) * 500 * time.Millisecond), Timestamps: ts,
			DeltaBytesReceived: i(recv), DeltaDataSegsIn: i(recv / 1000), DeltaRcvOOOPack: i(recv / 10000), RcvRTT: f(70), MinRTT: f(40)}
		cur.RecvSlots = advanceRecvSlots(cur, prev)
		prev = cur
		return cur
	}
	early := poll(1, 100_000, true).RecvSlots
	poll(2, 100_000, false) // counted, but no queue sample without timestamps
	poll(3, 500, true)      // a trickle: not counted
	c := poll(4, 100_000, true)
	if len(c.RecvSlots) != 1 {
		t.Fatalf("2 s of polls should fill one slot, got %d", len(c.RecvSlots))
	}
	if s := c.RecvSlots[0]; s.Segs != 300 || s.OOO != 30 || len(s.RTTMS) != 2 || s.RTTMS[0] != 70 {
		t.Errorf("slot = %+v", s)
	}
	if early[0].Segs != 100 || len(early[0].RTTMS) != 1 {
		t.Errorf("extending a slot changed the earlier snapshot's copy: %+v", early[0])
	}
	if old := (&model.Connection{Timestamp: t0}); advanceRecvSlots(old, prev) != nil {
		t.Errorf("without delta counters there are no slots")
	}
}
