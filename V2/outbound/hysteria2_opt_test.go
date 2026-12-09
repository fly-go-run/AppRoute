package outbound

import (
	"errors"
	"net"
	"testing"
)

type mockBufPC struct {
	net.PacketConn
	maxOK      int
	readTries  []int
	writeTries []int
}

func (m *mockBufPC) SetReadBuffer(n int) error {
	m.readTries = append(m.readTries, n)
	if n > m.maxOK {
		return errors.New("ENOBUFS")
	}
	return nil
}

func (m *mockBufPC) SetWriteBuffer(n int) error {
	m.writeTries = append(m.writeTries, n)
	if n > m.maxOK {
		return errors.New("ENOBUFS")
	}
	return nil
}

func TestHysteria2TuneUDPBuffersFallback(t *testing.T) {
	for _, tc := range []struct {
		name  string
		maxOK int
		want  []int
	}{
		{"4MiB succeeds", 4 << 20, []int{4 << 20}},
		{"fallback to 2MiB", 2 << 20, []int{4 << 20, 2 << 20}},
		{"fallback to 1MiB", 1 << 20, []int{4 << 20, 2 << 20, 1 << 20}},
		{"all fail ignored", 0, []int{4 << 20, 2 << 20, 1 << 20}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := &mockBufPC{maxOK: tc.maxOK}
			tuneUDPBuffers(m)
			if len(m.readTries) != len(tc.want) || len(m.writeTries) != len(tc.want) {
				t.Fatalf("got read=%v write=%v, want %v", m.readTries, m.writeTries, tc.want)
			}
			for i := range tc.want {
				if m.readTries[i] != tc.want[i] || m.writeTries[i] != tc.want[i] {
					t.Fatalf("step %d: read=%d write=%d want=%d", i, m.readTries[i], m.writeTries[i], tc.want[i])
				}
			}
		})
	}
}
