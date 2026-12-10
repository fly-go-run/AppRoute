package node

import (
	"bytes"
	"errors"
	"strings"

	yaml "go.yaml.in/yaml/v3"
)

// Errors of a subscription body as a whole. They are fixed texts: a body can hold credentials.
var (
	ErrEmpty         = errors.New("node: the subscription is empty")
	ErrProvidersOnly = errors.New("node: the configuration has proxy-providers but no proxies")
	ErrNoNodes       = errors.New("node: no usable proxies")
)

// ParseLinks reads a text of share links, one per line (blank lines and lines starting with `#` are skipped). A line
// that gives no node is counted in Skipped and listed by its 1-based number in InvalidLines. Nodes keep the names their
// links give, which may repeat or be empty.
func ParseLinks(text string) Result {
	var res Result
	for i, line := range normalizeLines(text) {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		d, err := ParseLink(line)
		if err != nil {
			res.Skipped++
			res.InvalidLines = append(res.InvalidLines, i+1)
			continue
		}
		res.Nodes = append(res.Nodes, d)
	}
	return res
}

func normalizeLines(s string) []string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	s = strings.ReplaceAll(s, "\r", "\n")
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = strings.TrimSpace(l)
	}
	return lines
}

// ParseClash reads the entries of a Clash file's `proxies:` list. An entry that is not a mapping, or is not a valid
// node, is counted in Skipped.
func ParseClash(data []byte) (Result, error) {
	proxies, providers, ok := clashDoc(data)
	if !ok || (proxies == nil && !providers) {
		return Result{}, ErrNoNodes
	}
	if proxies == nil {
		return Result{}, ErrProvidersOnly
	}
	var res Result
	for _, e := range proxies {
		m, isMap := e.(map[string]any)
		if !isMap {
			res.Skipped++
			continue
		}
		d, err := fromFields(m)
		if err != nil {
			res.Skipped++
			continue
		}
		res.Nodes = append(res.Nodes, d)
	}
	return res, nil
}

// clashDoc reads a YAML document with a `proxies:` or `proxy-providers:` key. Entries are decoded loosely, so one
// that is not a mapping does not cost the file.
func clashDoc(data []byte) (proxies []any, providers, ok bool) {
	var doc struct {
		Proxies   []any          `yaml:"proxies"`
		Providers map[string]any `yaml:"proxy-providers"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil || (doc.Proxies == nil && doc.Providers == nil) {
		return nil, false, false
	}
	return doc.Proxies, doc.Providers != nil, true
}

// ParseSubscription reads a downloaded subscription body: a Clash file with `proxies:`, a sing-box JSON configuration
// with `outbounds`, or share links (plain or base64). A file that only has `proxy-providers` is refused
// (ErrProvidersOnly). Entries that are not proxy servers (direct, reject, ...), have no name or type, name a
// `dialer-proxy`, or are not valid nodes are counted in Skipped; the names of the nodes are trimmed and kept as the
// source gives them (duplicates are the caller's to settle).
func ParseSubscription(body []byte) (Result, error) {
	body = bytes.TrimSpace(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")))
	if len(body) == 0 {
		return Result{}, ErrEmpty
	}
	var res Result
	if proxies, providers, ok := clashDoc(body); ok {
		if proxies == nil {
			_ = providers
			return Result{}, ErrProvidersOnly
		}
		for _, e := range proxies {
			m, isMap := e.(map[string]any)
			if !isMap {
				res.Skipped++
				continue
			}
			typ, _ := m["type"].(string)
			if _, named := m["name"].(string); !named || nonProxyTypes[lower(typ)] {
				res.Skipped++
				continue
			}
			d, err := fromFields(m)
			if err != nil {
				res.Skipped++
				continue
			}
			res.Nodes = append(res.Nodes, d)
		}
	} else if outbounds, ok := singboxDoc(body); ok {
		res = parseSingBoxOutbounds(outbounds, true)
	} else {
		text := string(body)
		if raw, ok := decodeBase64(strings.TrimSpace(text)); ok {
			text = string(raw)
		}
		res = ParseLinks(text)
	}
	kept := res.Nodes[:0]
	for _, d := range res.Nodes {
		d.Name = strings.TrimSpace(d.Name)
		if d.Name == "" || d.Type == "" || d.DialerProxy != "" {
			res.Skipped++
			continue
		}
		kept = append(kept, d)
	}
	res.Nodes = kept
	if len(res.Nodes) == 0 {
		return Result{}, ErrNoNodes
	}
	return res, nil
}

// Parse reads one Clash-schema node. The caller must keep the source map immutable.
func Parse(fields map[string]any) (Def, error) { return fromFields(fields) }
