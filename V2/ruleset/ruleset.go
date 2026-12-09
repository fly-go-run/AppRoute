// Package ruleset turns the bytes of a rule set (what a download or the cache file holds) into a rule.Set: the formats text,
// yaml, list and mrs, the behaviours domain, ipcidr and classical. It only loads; where the bytes come from, when they are
// refreshed and which version is live belong to the caller (V2-R9 step S7).
//
// Every error is one of the fixed values below. The text of a rule set can be a pasted secret and a rule set address can carry
// a token, so no message ever quotes the content, a line or the cause of a library error; the app turns these phrases into
// its own text.
package ruleset

import (
	"bytes"
	"errors"
	"strings"

	"github.com/fly-go-run/AppRoute/V2/rule"
)

// The errors Load returns. Their texts are the canonical phrases the Swift side matches (RuleSetProbeFailure and the rule set
// failure reasons), so they are part of the contract.
var (
	// ErrEmpty: the content holds no usable entry. An empty set would route nothing, so it is never loaded.
	ErrEmpty = errors.New("the rule set has no usable entries")
	// ErrTooMany: more than Options.MaxEntries entries (or an mrs file that expands past what a rule set may need).
	ErrTooMany = errors.New("the rule set has too many entries")
	// ErrMixedPolicies: a list whose lines carry different policies; that belongs to rule import, not to one set with one target.
	ErrMixedPolicies = errors.New("the list carries different policies")
	// ErrInvalid: the bytes are not a rule set of the chosen format and behaviour (also an unknown format, behaviour or a
	// combination that does not exist, such as a classical mrs).
	ErrInvalid = errors.New("the rule set could not be parsed")
)

// Behavior says what the entries are.
type Behavior string

const (
	Domain    Behavior = "domain"
	IPCIDR    Behavior = "ipcidr"
	Classical Behavior = "classical"
)

// Format says how the entries are written.
type Format string

const (
	Text Format = "text" // one entry per line
	YAML Format = "yaml" // a `payload:` (or `rules:`) list
	List Format = "list" // Shadowrocket / Surge lines, classical only
	MRS  Format = "mrs"  // the binary form, domain and ipcidr only
)

// DefaultMaxEntries bounds what one set may hold; the download limit bounds bytes, this bounds what the bytes can expand to.
const DefaultMaxEntries = 2_000_000

// DefaultMaxBytes bounds the text of all entries together, counted after YAML anchors and aliases are expanded (a small file can
// name one long scalar thousands of times). The download limit is 64 MiB; so is this.
const DefaultMaxBytes = 64 << 20

// Options tunes Load; the zero value is what the product uses.
type Options struct {
	MaxEntries int // 0 = DefaultMaxEntries
	MaxBytes   int // 0 = DefaultMaxBytes
}

// Set is a loaded rule set: ask it through rule.Set.
type Set interface {
	rule.Set
	// Count is the number of entries the set holds: those that were read, not the skipped ones.
	Count() int
	// Skipped is the number of entries that were not usable and were left out. It is only a number; the entries are never kept.
	Skipped() int
}

// Load reads buf as a rule set. A set without a single usable entry is ErrEmpty; entries that cannot be used are skipped and
// counted, as the proxy engine's loader does.
func Load(buf []byte, behavior Behavior, format Format, o Options) (Set, error) {
	if o.MaxEntries <= 0 {
		o.MaxEntries = DefaultMaxEntries
	}
	if o.MaxBytes <= 0 {
		o.MaxBytes = DefaultMaxBytes
	}
	switch behavior {
	case Domain, IPCIDR, Classical:
	default:
		return nil, ErrInvalid
	}
	var s Set
	var err error
	switch format {
	case MRS:
		s, err = loadMRS(buf, behavior, o)
	case Text, YAML, List:
		if format == List && behavior != Classical {
			return nil, ErrInvalid // a list's lines are rules; nothing else reads them
		}
		s, err = loadText(buf, behavior, format, o)
	default:
		return nil, ErrInvalid
	}
	if err != nil {
		return nil, err
	}
	if s.Count() == 0 {
		return nil, ErrEmpty
	}
	return s, nil
}

// builder collects the entries of one behaviour.
type builder interface {
	add(entry string) // an entry that cannot be used is counted as skipped, never reported
	finish() (Set, error)
}

func loadText(buf []byte, behavior Behavior, format Format, o Options) (Set, error) {
	buf = bytes.TrimPrefix(buf, []byte("\xef\xbb\xbf")) // a BOM would hide the first line
	if format == List {
		// A whole-list check first: a refresh that brings a second policy must fail like a parse error, so the data that is
		// loaded stays.
		if len(Analyze(string(buf)).Policies) > 1 {
			return nil, ErrMixedPolicies
		}
	}
	var b builder
	switch behavior {
	case Domain:
		b = &domainBuilder{arena: make([]byte, 0, min(len(buf), o.MaxBytes)*2)} // a name makes at most two keys, none longer than its line
	case IPCIDR:
		b = &cidrBuilder{}
	default:
		b = &classicalBuilder{}
	}
	n, spent := 0, 0
	feed := func(entry string) error {
		if entry == "" {
			return nil
		}
		if n++; n > o.MaxEntries {
			return ErrTooMany
		}
		// Every entry is paid for before it is looked at, also the ones that turn out unusable: an entry too long to be a name is
		// skipped, but a YAML alias can hand over the same long entry thousands of times. A name makes up to two keys.
		if spent += 2 * len(entry); spent > o.MaxBytes || spent < 0 {
			return ErrTooMany
		}
		b.add(entry)
		return nil
	}
	var err error
	if format == YAML {
		err = yamlEntries(buf, feed)
	} else {
		err = lineEntries(string(buf), format == List, feed)
	}
	if err != nil {
		return nil, err
	}
	return b.finish()
}

// lineEntries hands over the entries of a text or list set: blank lines and comments (`#`, `//`; a list also `;`) are not
// entries, and a list line is first reduced to the classical entry it stands for.
func lineEntries(text string, list bool, feed func(string) error) error {
	for len(text) > 0 {
		line := text
		if i := strings.IndexByte(text, '\n'); i >= 0 {
			line, text = text[:i], text[i+1:]
		} else {
			text = ""
		}
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || strings.HasPrefix(line, "//") {
			continue
		}
		if list {
			l := classifyListLine(line)
			if l.outcome != listKept {
				continue
			}
			line = l.entry
		}
		if err := feed(line); err != nil {
			return err
		}
	}
	return nil
}
