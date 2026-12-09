package transport

import "net"

// h2FrameClamp is the frame size an HTTP/2 client is told to write: the smallest the protocol allows (RFC 9113 §6.5.2),
// which is also what browsers write.
const h2FrameClamp = 16384

// settingsClamp rewrites SETTINGS_MAX_FRAME_SIZE in the first SETTINGS frame the server sends to h2FrameClamp. Go's
// HTTP/2 client gives every request that has a streaming body a scratch buffer as large as the peer's maximum frame
// size (up to 512 KB) and keeps it for as long as the stream lives, idle or not; Xray's server announces 1 MiB, so an
// idle stream costs half a megabyte. With the clamp it costs 16 KB, and a smaller frame than the server would take is
// always valid. Only the first frame is looked at (that is where a server announces it); nothing else is touched.
type settingsClamp struct {
	net.Conn

	done    bool
	hdr     [9]byte
	hdrN    int
	payload int // bytes of the frame's payload still to come
	off     int // position within the payload
	isSet   bool
	idHi    byte
	idLo    byte
}

func (c *settingsClamp) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 && !c.done {
		c.rewrite(p[:n])
	}
	return n, err
}

const (
	h2FrameSettings       = 0x4
	h2FlagAck             = 0x1
	h2SettingMaxFrameSize = 0x5
)

func (c *settingsClamp) rewrite(b []byte) {
	for len(b) > 0 && !c.done {
		if c.hdrN < len(c.hdr) { // the 9-byte frame header
			k := copy(c.hdr[c.hdrN:], b)
			c.hdrN += k
			b = b[k:]
			if c.hdrN < len(c.hdr) {
				return
			}
			c.payload = int(c.hdr[0])<<16 | int(c.hdr[1])<<8 | int(c.hdr[2])
			c.isSet = c.hdr[3] == h2FrameSettings && c.hdr[4]&h2FlagAck == 0 && c.payload%6 == 0
			c.off = 0
			if !c.isSet {
				c.done = true // not a SETTINGS frame first: nothing to clamp
				return
			}
			if c.payload == 0 {
				c.done = true
				return
			}
			continue
		}
		// Payload: entries of 6 bytes, a 16-bit id and a 32-bit value.
		k := min(len(b), c.payload-c.off)
		for i := 0; i < k; i++ {
			switch pos := (c.off + i) % 6; {
			case pos == 0:
				c.idHi = b[i]
			case pos == 1:
				c.idLo = b[i]
			case c.idHi == 0 && c.idLo == h2SettingMaxFrameSize:
				switch pos {
				case 2, 3:
					b[i] = 0
				case 4:
					b[i] = byte(h2FrameClamp >> 8)
				case 5:
					b[i] = byte(h2FrameClamp & 0xFF)
				}
			}
		}
		c.off += k
		b = b[k:]
		if c.off == c.payload {
			c.done = true
		}
	}
}
