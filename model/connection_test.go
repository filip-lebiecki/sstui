package model

import "testing"

func ptr(s string) *string { return &s }

func TestConnKeyDisambiguatesReusePort(t *testing.T) {
	// Two SO_REUSEPORT listeners: identical 4-tuple, distinct inodes.
	a := &Connection{Protocol: "tcp", LocalAddr: "0.0.0.0", LocalPort: "443",
		PeerAddr: "0.0.0.0", PeerPort: "*", Inode: ptr("1001")}
	b := &Connection{Protocol: "tcp", LocalAddr: "0.0.0.0", LocalPort: "443",
		PeerAddr: "0.0.0.0", PeerPort: "*", Inode: ptr("1002")}
	if a.ConnKey() == b.ConnKey() {
		t.Errorf("expected distinct keys for distinct inodes, both = %q", a.ConnKey())
	}
}

func TestConnKeyStableForSameSocket(t *testing.T) {
	// Same socket seen in two polls keeps the same inode → same key.
	a := &Connection{Protocol: "tcp", LocalAddr: "10.0.0.1", LocalPort: "22",
		PeerAddr: "10.0.0.2", PeerPort: "5555", Inode: ptr("42")}
	b := &Connection{Protocol: "tcp", LocalAddr: "10.0.0.1", LocalPort: "22",
		PeerAddr: "10.0.0.2", PeerPort: "5555", Inode: ptr("42")}
	if a.ConnKey() != b.ConnKey() {
		t.Errorf("expected stable key, got %q vs %q", a.ConnKey(), b.ConnKey())
	}
}

func TestConnKeyFallsBackWithoutInode(t *testing.T) {
	// Unprivileged ss (nil inode) and the "0" sentinel both fall back to the
	// bare 4-tuple, so the key matches a tuple-only connection.
	base := &Connection{Protocol: "tcp", LocalAddr: "1.2.3.4", LocalPort: "80",
		PeerAddr: "5.6.7.8", PeerPort: "9000"}
	nilInode := *base
	zeroInode := *base
	zeroInode.Inode = ptr("0")
	if nilInode.ConnKey() != base.ConnKey() {
		t.Errorf("nil inode key %q != tuple key %q", nilInode.ConnKey(), base.ConnKey())
	}
	if zeroInode.ConnKey() != base.ConnKey() {
		t.Errorf("inode-0 key %q != tuple key %q", zeroInode.ConnKey(), base.ConnKey())
	}
}

func TestParseSSDuration(t *testing.T) {
	for in, want := range map[string]float64{
		"50sec": 50000, "6.077sec": 6077, "200ms": 200, "2min": 120000, "1min49sec": 109000,
	} {
		if got, ok := ParseSSDuration(in); !ok || got != want {
			t.Errorf("ParseSSDuration(%q) = %v, %v; want %v", in, got, ok, want)
		}
	}
	for _, bad := range []string{"", "abc", "5hours", "1.2.3sec"} {
		if _, ok := ParseSSDuration(bad); ok {
			t.Errorf("ParseSSDuration(%q) should fail", bad)
		}
	}
}

// TestLatency: a latency reads in milliseconds with its unit, always; under
// 1 ms it keeps two significant digits, so the microseconds of a loopback or
// LAN round trip (tcp_info's resolution) don't round to 0.
func TestLatency(t *testing.T) {
	for _, tt := range []struct {
		ms   float64
		want string
	}{
		{0, "0ms"},
		{0.001, "0.0010ms"}, // 1 µs, tcp_info's resolution
		{0.006, "0.0060ms"},
		{0.046, "0.046ms"}, // a loopback RTT that used to read 0.0
		{0.151, "0.15ms"},
		{0.994, "0.99ms"},
		{0.995, "1.0ms"}, // rounds up into the next band
		{2.34, "2.3ms"},
		{20.1, "20.1ms"},
		{99.94, "99.9ms"},
		{99.96, "100ms"},
		{156.4, "156ms"},
		{1332, "1332ms"},
		{120000, "120000ms"}, // TCP's RTO ceiling stays in ms: one unit per column
		{-1, "-"},
	} {
		if got := Latency(tt.ms); got != tt.want {
			t.Errorf("Latency(%v) = %q, want %q", tt.ms, got, tt.want)
		}
	}
}
