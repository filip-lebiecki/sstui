package model

import (
	"math"
	"strconv"
)

// ParseSSDuration parses an ss timer duration into milliseconds. ss prints
// them as a run of <number><unit> parts: "50sec", "6.077sec", "200ms",
// "2min", "1min49sec". ok is false for anything else.
func ParseSSDuration(s string) (ms float64, ok bool) {
	if s == "" {
		return 0, false
	}
	for s != "" {
		i := 0
		for i < len(s) && (s[i] >= '0' && s[i] <= '9' || s[i] == '.') {
			i++
		}
		j := i
		for j < len(s) && s[j] >= 'a' && s[j] <= 'z' {
			j++
		}
		v, err := strconv.ParseFloat(s[:i], 64)
		if err != nil {
			return 0, false
		}
		var mult float64
		switch s[i:j] {
		case "min":
			mult = 60_000
		case "sec", "s":
			mult = 1000
		case "ms":
			mult = 1
		default:
			return 0, false
		}
		ms += v * mult
		s = s[j:]
	}
	return ms, true
}

// Latency renders a latency (RTT, RTO, ATO, ...) given in milliseconds, as ss
// prints them: always in ms, always with the unit, so a column of them
// compares at a glance. Under 1 ms it keeps two significant digits: tcp_info
// counts in microseconds, and a loopback or LAN round trip of 46 µs must not
// read as 0. From 1 ms one decimal, from 100 ms none.
func Latency(ms float64) string {
	switch {
	case ms < 0:
		return "-"
	case ms == 0:
		return "0ms"
	case ms >= 99.95: // 100 once rounded to one decimal
		return strconv.FormatFloat(ms, 'f', 0, 64) + "ms"
	case ms >= 0.995: // 1.0 once rounded to two digits
		return strconv.FormatFloat(ms, 'f', 1, 64) + "ms"
	}
	digits := 1 - int(math.Floor(math.Log10(ms)))
	return strconv.FormatFloat(ms, 'f', digits, 64) + "ms"
}
