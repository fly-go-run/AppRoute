package outbound

import (
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The two text forms a Hysteria 2 node's settings come in (a subscription's, a Clash file's).

var rateRe = regexp.MustCompile(`^(\d+)\s*([KMGT]?)([Bb])ps$`)

// ParseBandwidth reads a line speed into bytes per second: a bare number is megabits, otherwise "<n> <K|M|G|T>bps"
// (bits) or "<n> <K|M|G|T>Bps" (bytes), decimal multiples. "" is 0, unknown.
func ParseBandwidth(s string) (uint64, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, nil
	}
	if n, err := strconv.ParseUint(s, 10, 32); err == nil {
		return n * 1_000_000 / 8, nil
	}
	m := rateRe.FindStringSubmatch(s)
	if m == nil {
		return 0, errors.New("not a speed")
	}
	n, err := strconv.ParseUint(m[1], 10, 32)
	if err != nil {
		return 0, errors.New("not a speed")
	}
	mult := uint64(1)
	switch m[2] {
	case "K":
		mult = 1_000
	case "M":
		mult = 1_000_000
	case "G":
		mult = 1_000_000_000
	case "T":
		mult = 1_000_000_000_000
	}
	if n > math.MaxUint64/mult {
		return 0, errors.New("speed too large")
	}
	n *= mult
	if m[3] == "b" {
		n /= 8
	}
	return n, nil
}

// ParsePortList reads a list of ports and ranges separated by "," or "/" ("1000-2000,3000") into the ports, sorted and
// without repeats. "" and "*" are the empty list.
func ParsePortList(s string) ([]uint16, error) {
	s = strings.TrimSpace(s)
	if s == "" || s == "*" {
		return nil, nil
	}
	set := map[uint16]struct{}{}
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == '/' }) {
		lo, hi, isRange := strings.Cut(strings.TrimSpace(part), "-")
		a, err := parsePortNumber(lo)
		if err != nil {
			return nil, err
		}
		b := a
		if isRange {
			if b, err = parsePortNumber(hi); err != nil {
				return nil, err
			}
		}
		if a > b {
			a, b = b, a
		}
		for p := int(a); p <= int(b); p++ {
			set[uint16(p)] = struct{}{}
		}
	}
	out := make([]uint16, 0, len(set))
	for p := range set {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out, nil
}

func parsePortNumber(s string) (uint16, error) {
	n, err := strconv.ParseUint(strings.Trim(strings.TrimSpace(s), "[]"), 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("invalid port %q", s)
	}
	return uint16(n), nil
}

// ParseHopInterval reads "30" or "10-30" (seconds) into a range; "" is 0, 0, the default.
func ParseHopInterval(s string) (lo, hi time.Duration, err error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return 0, 0, nil
	}
	a, b, isRange := strings.Cut(s, "-")
	x, err := strconv.ParseUint(strings.TrimSpace(a), 10, 32)
	if err != nil {
		return 0, 0, errors.New("invalid hop interval")
	}
	y := x
	if isRange {
		if y, err = strconv.ParseUint(strings.TrimSpace(b), 10, 32); err != nil {
			return 0, 0, errors.New("invalid hop interval")
		}
	}
	if x > y {
		x, y = y, x
	}
	return time.Duration(x) * time.Second, time.Duration(y) * time.Second, nil
}
