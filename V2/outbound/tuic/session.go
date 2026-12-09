package tuic

import (
	"context"
	"io"
	"math/rand/v2"
	"net"
	"sync"
	"time"

	quic "github.com/apernet/quic-go"
)

// session is one QUIC connection to the server. It carries TCP streams (counted in n.streams, guarded by node.mu) and
// UDP associations.
type session struct {
	n    *node
	conn *quic.Conn
	pc   net.PacketConn

	// guarded by node.mu
	streams, assocs int
	lastUse         time.Time
	idleTimer       *time.Timer

	amu      sync.Mutex
	assocMap map[uint16]*assoc
	done     chan struct{}
	once     sync.Once
}

func newSession(n *node, conn *quic.Conn, pc net.PacketConn) *session {
	return &session{n: n, conn: conn, pc: pc, assocMap: map[uint16]*assoc{}, done: make(chan struct{})}
}

// authenticate sends the Authenticate command on a unidirectional stream. The token is bound to this TLS session, so
// a server that sees it knows the client holds the password without the password crossing the wire.
func (s *session) authenticate() error {
	state := s.conn.ConnectionState()
	token, err := state.TLS.ExportKeyingMaterial(string(s.n.cfg.UUID[:]), []byte(s.n.cfg.Password), 32)
	if err != nil {
		return err
	}
	msg := make([]byte, 0, 2+16+32)
	msg = append(msg, version, cmdAuthenticate)
	msg = append(msg, s.n.cfg.UUID[:]...)
	msg = append(msg, token...)
	st, err := s.conn.OpenUniStream()
	if err != nil {
		return err
	}
	if _, err := st.Write(msg); err != nil {
		return err
	}
	return st.Close()
}

// start runs the loops that receive from the server and ends the session when the connection ends.
func (s *session) start() {
	go func() {
		<-s.conn.Context().Done()
		s.close(context.Cause(s.conn.Context()))
	}()
	go s.datagramLoop()
	go s.uniStreamLoop()
}

// close ends the connection and every association on it. Streams end with the connection.
func (s *session) close(error) {
	s.once.Do(func() {
		close(s.done)
		s.n.forget(s)
		_ = s.conn.CloseWithError(0, "")
		_ = s.pc.Close()
		s.amu.Lock()
		list := make([]*assoc, 0, len(s.assocMap))
		for _, a := range s.assocMap {
			list = append(list, a)
		}
		s.assocMap = map[uint16]*assoc{}
		s.amu.Unlock()
		for _, a := range list {
			a.shut()
		}
	})
}

func (s *session) datagramLoop() {
	for {
		msg, err := s.conn.ReceiveDatagram(context.Background())
		if err != nil {
			s.close(err)
			return
		}
		if len(msg) < 2 || msg[0] != version {
			continue
		}
		switch msg[1] {
		case cmdPacket:
			if p, err := parsePacket(msg); err == nil {
				s.deliver(p)
			}
		case cmdHeartbeat: // keep-alives need no answer
		}
	}
}

func (s *session) uniStreamLoop() {
	for {
		st, err := s.conn.AcceptUniStream(context.Background())
		if err != nil {
			s.close(err)
			return
		}
		go s.readUniStream(st)
	}
}

// readUniStream reads one message from a unidirectional stream; the server sends a UDP packet that way in "quic" mode.
func (s *session) readUniStream(st *quic.ReceiveStream) {
	defer st.CancelRead(0)
	var head [2]byte
	if _, err := io.ReadFull(st, head[:]); err != nil || head[0] != version || head[1] != cmdPacket {
		return
	}
	p, err := readPacket(io.LimitReader(st, 1<<17))
	if err != nil {
		return
	}
	s.deliver(p)
}

func (s *session) deliver(p packet) {
	s.amu.Lock()
	a := s.assocMap[p.assoc]
	s.amu.Unlock()
	if a != nil {
		a.receive(p)
	}
}

// addAssoc registers a new association under a free random identifier.
func (s *session) addAssoc(a *assoc) bool {
	s.amu.Lock()
	defer s.amu.Unlock()
	select {
	case <-s.done:
		return false
	default:
	}
	for {
		id := uint16(rand.Uint32())
		if _, used := s.assocMap[id]; used || id == 0 {
			continue
		}
		a.id = id
		s.assocMap[id] = a
		return true
	}
}

func (s *session) removeAssoc(id uint16) {
	s.amu.Lock()
	delete(s.assocMap, id)
	s.amu.Unlock()
}
