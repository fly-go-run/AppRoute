package tuic

import (
	quic "github.com/apernet/quic-go"

	"github.com/fly-go-run/AppRoute/V2/outbound/tuic/internal/bbr"
)

// useBBR replaces the connection's controller with BBR. The profile was checked in New.
func useBBR(conn *quic.Conn, profile string) {
	p, _ := bbr.ParseProfile(profile)
	// Seed with the size QUIC itself starts at: a larger seed would make the first path MTU probe look like a decrease.
	size := min(conn.InitialPacketSize(), bbr.GetInitialPacketSize(conn.RemoteAddr()))
	if conn.InitialPacketSize() <= 0 {
		size = bbr.GetInitialPacketSize(conn.RemoteAddr())
	}
	conn.SetCongestionControl(bbr.NewBbrSender(bbr.DefaultClock{}, size, p))
}
