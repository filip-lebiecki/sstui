package ui

import (
	"strings"
	"testing"

	"sstui/poller"
)

// Tcp:CurrEstab is a gauge, the connections established right now: the
// kernel counts it up and down (tcp_set_state). Its change since the last
// poll is no per-second rate, and its falls were hidden (Delta drops them).
func TestSystemShowsCurrEstabAsALevel(t *testing.T) {
	prev := &poller.SysStat{Counters: map[string]int64{"Tcp:CurrEstab": 100}}
	cur := &poller.SysStat{Counters: map[string]int64{"Tcp:CurrEstab": 150}}
	var line string
	for _, l := range strings.Split(RenderSystem(cur, prev, 120, 40), "\n") {
		if strings.Contains(l, "CurrEstab") {
			line = l
		}
	}
	if !strings.Contains(line, "150") || strings.Contains(line, "/s") {
		t.Errorf("CurrEstab should show its level and no rate: %q", line)
	}
}
