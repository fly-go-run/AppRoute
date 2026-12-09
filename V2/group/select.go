package group

import (
	"context"
	"errors"
	"sync/atomic"

	"github.com/fly-go-run/AppRoute/V2/exit"
)

// SelectOptions configures a Select.
type SelectOptions struct {
	// DisableUDP makes the group carry no UDP whatever its members do.
	DisableUDP bool
	// OnChange is called after Set changed the choice (not after ForceSet, which restores a stored choice) on the goroutine
	// that changed it, so it must not block. nil: no notification.
	OnChange func(name string, r Reason)
}

// Select is a group whose member is picked by hand. With no pick it uses the first member.
type Select struct {
	name    string
	members []Member
	index   map[string]int // member name -> position of its first occurrence
	picked  atomic.Int32   // position of the picked member
	o       SelectOptions
}

// NewSelect makes a select group over members, which must not be empty.
func NewSelect(name string, members []Member, o SelectOptions) (*Select, error) {
	if len(members) == 0 {
		return nil, errors.New("group: a select group needs members")
	}
	s := &Select{name: name, members: append([]Member(nil), members...), index: make(map[string]int, len(members)), o: o}
	for i, m := range s.members {
		if _, dup := s.index[m.Name()]; !dup {
			s.index[m.Name()] = i
		}
	}
	return s, nil
}

func (s *Select) Name() string { return s.name }
func (s *Select) Kind() Kind   { return KindGroup }

// Members are the group's members in order.
func (s *Select) Members() []Member { return s.members }

// Current is the member the group uses now. Select has no lazy checks, so touch changes nothing; the parameter is the
// contract every group shares.
func (s *Select) Current(touch bool) Member { return s.members[s.picked.Load()] }

// Now is the name of the member in use.
func (s *Select) Now() string { return s.Current(false).Name() }

// Set picks a member by name.
func (s *Select) Set(name string) error {
	i, ok := s.index[name]
	if !ok {
		return errors.New("proxy not exist")
	}
	s.picked.Store(int32(i))
	if f := s.o.OnChange; f != nil {
		f(s.name, Manual)
	}
	return nil
}

// ForceSet restores a stored choice without telling anyone. A name that is not a member leaves the first member in use.
func (s *Select) ForceSet(name string) { s.picked.Store(int32(s.index[name])) }

func (s *Select) SupportsUDP() bool {
	return !s.o.DisableUDP && s.Current(false).SupportsUDP()
}

// Unwrap is the member in use, for either network.
func (s *Select) Unwrap(n Network, touch bool) Member { return s.Current(touch) }

func (s *Select) DialTCP(ctx context.Context, d *Dial) (TCPResult, error) {
	m := s.Current(true)
	if d.Dest.Strict && m.Kind() == KindDirect {
		return TCPResult{}, ErrStrictDirect
	}
	actx, cancel := exit.AttemptContext(ctx, m, d)
	r, err := m.DialTCP(actx, d)
	cancel()
	if err != nil {
		return TCPResult{}, err
	}
	r.Chain = prepend(s.name, r.Chain)
	return r, nil
}

func (s *Select) ListenUDP(ctx context.Context, d *Dial) (UDPResult, error) {
	m := s.Current(true)
	if s.o.DisableUDP {
		return UDPResult{}, ErrNoUDP
	}
	if d.Dest.Strict && m.Kind() == KindDirect {
		return UDPResult{}, ErrStrictDirect
	}
	r, err := m.ListenUDP(ctx, d)
	if err != nil {
		return UDPResult{}, err
	}
	r.Chain = prepend(s.name, r.Chain)
	return r, nil
}

// ResetSession and Close do nothing: a select group holds no transport session and no background work.
func (s *Select) ResetSession() {}
func (s *Select) Close() error  { return nil }

var _ Member = (*Select)(nil)
