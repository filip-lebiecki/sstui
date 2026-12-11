package ui

import (
	"strings"
	"testing"

	"sstui/model"
	"sstui/poller"
)

// TestQueuePressureSkipsListeners: a listener's Send-Q is its accept backlog
// and its Recv-Q the connections waiting to be accepted, not bytes, so an
// idle listener (backlog 4096) must not show as 4.0K of queued data and push
// sockets with data really stuck out of the table.
func TestQueuePressureSkipsListeners(t *testing.T) {
	buf := poller.NewBuffer()
	buf.AddSnapshot([]*model.Connection{
		{
			Protocol: "tcp", State: "LISTEN",
			LocalAddr: "0.0.0.0", LocalPort: "8080", PeerAddr: "0.0.0.0", PeerPort: "*",
			RecvQ: ip(0), SendQ: ip(4096), SkmemRB: ip(131072), SkmemTB: ip(16384),
		},
		{
			Protocol: "tcp", State: "ESTAB",
			LocalAddr: "10.0.0.1", LocalPort: "40000", PeerAddr: "192.0.2.77", PeerPort: "443",
			RecvQ: ip(0), SendQ: ip(3000), SkmemRB: ip(131072), SkmemTB: ip(16384),
		},
	})

	out := renderQueuePressure(buf.GetLatest())
	if strings.Contains(out, "0.0.0.0:*") {
		t.Errorf("idle listener listed as queue pressure:\n%s", out)
	}
	if !strings.Contains(out, "192.0.2.77:443") {
		t.Errorf("socket with 3000 B stuck in Send-Q missing:\n%s", out)
	}
}
