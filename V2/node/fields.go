package node

import (
	"fmt"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

// fields reads one node's options out of a Clash-schema mapping. Keys match without case and with `_` for `-`;
// values are read as a YAML file written by hand is usually meant: a number where a string is wanted is its digits, a
// string of digits where an integer is wanted is the integer, a number where a bool is wanted is true unless zero. A
// value of any other kind is an error naming the key. Only the first error is kept; later reads return zero values.
type fields struct {
	m    map[string]any
	err  *ParseError
	root *fields // the fields this one was nested in: an error anywhere is the node's error
}

func newFields(raw map[string]any) *fields {
	f := &fields{m: make(map[string]any, len(raw))}
	for k, v := range raw {
		f.m[normKey(k)] = v
	}
	return f
}

func normKey(k string) string { return strings.ToLower(strings.ReplaceAll(k, "_", "-")) }

func (f *fields) fail(key, reason string) {
	if f.root != nil {
		f.root.fail(key, reason)
		return
	}
	if f.err == nil {
		f.err = bad(key, reason)
	}
}

// has says the key is given with a value (a YAML null counts as absent).
func (f *fields) has(key string) bool {
	v, ok := f.m[key]
	return ok && v != nil
}

func (f *fields) str(key string) string {
	v := f.m[key]
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	}
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return strconv.FormatInt(rv.Int(), 10)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return strconv.FormatUint(rv.Uint(), 10)
	}
	// A float or a bool where text is wanted would have to be formatted back from a number the file wrote some other
	// way (1e3, 0.10): the original text is gone, so the entry is refused instead of guessed.
	f.fail(key, "not text")
	return ""
}

func (f *fields) integer(key string) int {
	v := f.m[key]
	if v == nil {
		return 0
	}
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return int(rv.Int())
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return int(rv.Uint())
	case reflect.Float32, reflect.Float64:
		return int(rv.Float())
	case reflect.String:
		n, err := strconv.ParseInt(rv.String(), 0, 64)
		if err == nil {
			return int(n)
		}
	}
	f.fail(key, "not a number")
	return 0
}

func (f *fields) boolean(key string) bool {
	v := f.m[key]
	if v == nil {
		return false
	}
	switch rv := reflect.ValueOf(v); rv.Kind() {
	case reflect.Bool:
		return rv.Bool()
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return rv.Int() != 0
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return rv.Uint() != 0
	}
	f.fail(key, "not a boolean")
	return false
}

// optBool is boolean for a key where "not given" differs from false.
func (f *fields) optBool(key string) *bool {
	if !f.has(key) {
		return nil
	}
	b := f.boolean(key)
	return &b
}

// strs reads a list of strings; nil when the key is absent. A single string is not a list.
func (f *fields) strs(key string) []string {
	v := f.m[key]
	if v == nil {
		return nil
	}
	switch x := v.(type) {
	case []string:
		return append([]string{}, x...)
	case []any:
		out := make([]string, 0, len(x))
		for _, e := range x {
			if e == nil {
				out = append(out, "")
				continue
			}
			tmp := &fields{m: map[string]any{key: e}}
			out = append(out, tmp.str(key))
			if tmp.err != nil {
				f.fail(key, tmp.err.Reason)
				return nil
			}
		}
		return out
	}
	f.fail(key, "not a list")
	return nil
}

// strMap reads a mapping of text to text (headers); nil when absent.
func (f *fields) strMap(key string) map[string]string {
	v := f.m[key]
	if v == nil {
		return nil
	}
	out := map[string]string{}
	switch x := v.(type) {
	case map[string]string:
		for k, s := range x {
			out[k] = s
		}
	case map[string]any:
		for k, e := range x {
			tmp := &fields{m: map[string]any{key: e}}
			out[k] = tmp.str(key)
			if tmp.err != nil {
				f.fail(key, tmp.err.Reason)
				return nil
			}
		}
	case map[any]any:
		for k, e := range x {
			tmp := &fields{m: map[string]any{key: e}}
			out[fmt.Sprint(k)] = tmp.str(key)
			if tmp.err != nil {
				f.fail(key, tmp.err.Reason)
				return nil
			}
		}
	default:
		f.fail(key, "not a mapping")
		return nil
	}
	return out
}

// sub reads a nested mapping; an absent key gives an empty one (its keys read as absent).
func (f *fields) sub(key string) *fields {
	v := f.m[key]
	switch x := v.(type) {
	case nil:
		return &fields{m: map[string]any{}, root: f.top()}
	case map[string]any:
		s := newFields(x)
		s.root = f.top()
		return s
	case map[any]any:
		raw := make(map[string]any, len(x))
		for k, e := range x {
			raw[fmt.Sprint(k)] = e
		}
		s := newFields(raw)
		s.root = f.top()
		return s
	}
	f.fail(key, "not a mapping")
	return &fields{m: map[string]any{}, root: f.top()}
}

// size is the number of entries of a mapping (0 for an absent or empty one).
func (f *fields) size(key string) int {
	switch x := f.m[key].(type) {
	case map[string]any:
		return len(x)
	case map[any]any:
		return len(x)
	case map[string]string:
		return len(x)
	}
	return 0
}

// set says the key holds a mapping with at least one value that is not a zero value: the Clash options of a feature
// (ech-opts, restls-opts, ...) that are all zero or all off leave the node as it is.
func (f *fields) set(key string) bool { return nonZero(f.m[key]) }

func nonZero(v any) bool {
	switch x := v.(type) {
	case nil:
		return false
	case map[string]any:
		for _, e := range x {
			if nonZero(e) {
				return true
			}
		}
		return false
	case map[any]any:
		for _, e := range x {
			if nonZero(e) {
				return true
			}
		}
		return false
	case map[string]string:
		return len(x) > 0
	case []any:
		return len(x) > 0
	}
	rv := reflect.ValueOf(v)
	return rv.IsValid() && !rv.IsZero()
}

func (f *fields) top() *fields {
	if f.root != nil {
		return f.root
	}
	return f
}

// firstErr returns the first read error, if any.
func (f *fields) firstErr() error {
	if t := f.top(); t.err != nil {
		return t.err
	}
	return nil
}

// unknown lists, sorted, the keys of the mapping that hold a value and are not in known.
func (f *fields) unknown(known map[string]bool) []string {
	var out []string
	for k, v := range f.m {
		if !known[k] && nonZero(v) {
			out = append(out, k)
		}
	}
	slices.Sort(out)
	return out
}
