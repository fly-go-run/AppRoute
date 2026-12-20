package engine

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	log "github.com/fly-go-run/AppRoute/core/internal/corelog"
)

const selectionFile = "selections.v1.json"

// Selection writes and configuration publication share this lock. Candidate
// construction owns a private map; only a successful durable write commits it.
var selectionTxn sync.Mutex
var selections = &selectionStore{values: map[string]string{}}

type selectionStore struct {
	path   string
	values map[string]string
	// keepFile: the existing file could not be read (a transient I/O error, not a parse failure). The store starts on the
	// defaults but never writes over that file, which may still hold every saved choice; choices live in memory until a
	// later start reads the file again.
	keepFile bool
}
type selectionDocument struct {
	Version    int               `json:"version"`
	Selections map[string]string `json:"selections"`
}

// loadSelections never fails: the state file belongs to the root-owned container, so a user cannot delete a bad one, and
// a start that fails on it keeps every strict app blocked. A selection file that does not parse moves to
// selections.v1.json.bad (replacing an older one) and the groups start on their defaults. A missing file also means
// the defaults. Log lines carry no file content.
func loadSelections(home string) *selectionStore {
	s := &selectionStore{path: filepath.Join(home, selectionFile), values: map[string]string{}}
	b, err := os.ReadFile(s.path)
	if err == nil {
		var doc selectionDocument
		if json.Unmarshal(b, &doc) != nil || doc.Version != 1 || doc.Selections == nil {
			_ = os.Remove(s.path + ".bad")
			if os.Rename(s.path, s.path+".bad") != nil {
				_ = os.Remove(s.path)
			}
			log.Warnln("[R9] selection state unreadable, set aside as %s.bad; groups start on their defaults", selectionFile)
			return s
		}
		s.values = doc.Selections
		return s
	}
	if !errors.Is(err, os.ErrNotExist) {
		log.Warnln("[R9] selection state cannot be read; groups start on their defaults and the file is left as it is")
		s.keepFile = true
		return s
	}
	return s
}
func (s *selectionStore) save(values map[string]string) error {
	if s.keepFile {
		s.values = copyMap(values)
		return nil
	}
	b, err := json.Marshal(selectionDocument{Version: 1, Selections: values})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(s.path), ".selections-*")
	if err != nil {
		return err
	}
	name := f.Name()
	defer os.Remove(name)
	if _, err = f.Write(append(b, '\n')); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	if err = os.Rename(name, s.path); err != nil {
		return err
	}
	s.values = copyMap(values)
	return nil
}

// saveWithDocument publishes the caller's staged document as the last
// fallible step. On failure the running selectors must keep their old choices.
func (s *selectionStore) saveWithDocument(values map[string]string, install func() error) error {
	before := s.values
	if err := s.save(values); err != nil {
		return err
	}
	if install != nil {
		if err := install(); err != nil {
			rollback := s.save(before)
			s.values = before
			return errors.Join(err, rollback)
		}
	}
	return nil
}

// commit durably stores the choice immediately before the infallible publish.
// The caller holds selectionTxn and has already completed all fallible work.
// A failed write never invokes publish or mutates the store's values.
func (s *selectionStore) commit(values map[string]string, publish func()) error {
	if err := s.save(values); err != nil {
		return err
	}
	publish()
	return nil
}

// groupSelectionAliases maps a renamed built-in select group to its previous name so upgrading users keep their
// persisted or live choice instead of falling back to `initial`.
var groupSelectionAliases = map[string]string{
	"其他国外 AI": "国外 AI",
}

// restoreNativeSelections only mutates newly built candidate groups. Reused
// groups retain their live choice. Every returned change is staged until commit.
func restoreNativeSelections(exits map[string]V2X.Exit, old *snapshot, ns nodeSet, stored, pending, moves map[string]string) map[string]string {
	next := copyMap(stored)
	initial := map[string]string{}
	for _, g := range ns.profileGroups {
		initial[g.name] = g.initial
	}
	// The choice of another group can itself be a renamed group. Keep real
	// nodes/groups with the old name, and never invent an unavailable member.
	renamed := map[string]string{}
	for current, legacy := range groupSelectionAliases {
		if _, ok := exits[current].(V2X.Chooser); ok && exits[legacy] == nil {
			renamed[legacy] = current
		}
	}
	member := func(name string) string {
		if replacement := renamed[name]; replacement != "" {
			return replacement
		}
		return name
	}
	for name, x := range exits {
		ch, ok := x.(V2X.Chooser)
		if !ok {
			continue
		}
		if old != nil && old.exits[name] == x {
			continue
		}
		picked := next[name]
		_, manual := x.(*nativeSelect)
		if manual && old != nil {
			if prev, ok := old.exits[name].(V2X.Chooser); ok {
				picked = prev.Now()
			}
		}
		if picked == "" {
			if alias := groupSelectionAliases[name]; alias != "" && renamed[alias] == name {
				if manual && old != nil {
					if prev, ok := old.exits[alias].(V2X.Chooser); ok {
						picked = prev.Now()
					}
				}
				if picked == "" {
					picked = next[alias]
				}
			}
		}
		picked = member(picked)
		if !chooserHas(ch, picked) {
			if to := moves[picked]; to != "" && chooserHas(ch, to) {
				picked = to
			} else {
				picked = initial[name]
			}
		}
		if p := member(pending[name]); p != "" && chooserHas(ch, p) {
			picked = p
		}
		if picked != "" && chooserHas(ch, picked) {
			ch.ForceSet(picked)
			next[name] = picked
		}
	}
	return next
}
func chooserHas(ch V2X.Chooser, name string) bool {
	for _, m := range ch.Members() {
		if m.Name() == name {
			return true
		}
	}
	return false
}
