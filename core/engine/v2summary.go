package engine

import (
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
	V2N "github.com/fly-go-run/AppRoute/V2/node"
	log "github.com/fly-go-run/AppRoute/core/internal/corelog"
)

// What the core serves, as one content-free line after every successful Start, Apply, UpdateNodes, Reload and subscription
// refresh. Counts and option names only: no node name, server, port, credential, URL or subscription name ever enters it
// (every option name comes from the fixed lists of the node reader, every protocol and group kind from a closed
// list below).
//
// Where it goes. The core's log has no route into the unified log (it is logrus on the extension's stdout; nothing in
// TransparentProxy/ captures it, and its lines carry no app-bundle subsystem), so the line is also written to
// <home>/v2-summary.txt, which the owner reads with `cat`, and Status carries it as "v2" for the diagnostics bundle.

// v2SummaryFile is the last summary, next to core-crash.log in the core home.
const v2SummaryFile = "v2-summary.txt"

var lastSummary atomic.Pointer[string]

// logV2Summary is called with the engine lock held, after the nodes and groups of ns are published.
func logV2Summary(stage, homeDir string, ns nodeSet) {
	defs := ns.nodes
	if ns.tailscale != nil {
		defs = append(ns.nodes[:len(ns.nodes):len(ns.nodes)], V2N.Def{Name: TailscaleName, Type: "tailscale"}) // counted like a node
	}
	line := buildV2Report(stage, defs, cur.Load().exits).String()
	lastSummary.Store(&line)
	log.Warnln("%s", line)
	_ = writeFileAtomic(filepath.Join(homeDir, v2SummaryFile), []byte(line+"\n"), 0o644)
}

// applyStage names an apply in the summary: a subscription refresh, or any other candidate.
func applyStage(in applyInput) string {
	if in.refresh != nil {
		return "refresh"
	}
	return "apply"
}

type stat struct {
	v2, unavailable int
	options         map[string]int // option name -> nodes it keeps unavailable
}

func (s *stat) add(served bool, options []string) {
	if served {
		s.v2++
		return
	}
	s.unavailable++
	for _, o := range options {
		if s.options == nil {
			s.options = map[string]int{}
		}
		s.options[o]++
	}
}

type v2Report struct {
	stage         string
	nodes, groups map[string]*stat
	fakeIP        string // "v2" while a fake-IP pool is open, else "off"
}

// buildV2Report reads the outcome: defs are the node definitions of the configuration, proxies the table that is published.
func buildV2Report(stage string, defs []V2N.Def, proxies map[string]V2X.Exit) v2Report {
	r := v2Report{stage: stage, nodes: map[string]*stat{}, groups: map[string]*stat{}}
	for _, def := range defs {
		kind := protocolOf(def.Type)
		served := false
		if p := proxies[def.Name]; p != nil {
			n, ok := p.(*nodeExit)
			served = ok && n.ob != nil
		}
		if r.nodes[kind] == nil {
			r.nodes[kind] = &stat{}
		}
		var options []string
		if !served {
			// The names are the fixed ones of the node reader's lists, never a value; a type it has no outbound for is "type".
			if kind != "tailscale" {
				options = append(options, def.Unsupported...)
			}
			if len(options) == 0 {
				options = []string{"other"} // V2 declined without a named option: an invalid value, or options it did not accept
			}
		}
		r.nodes[kind].add(served, options)
	}
	for _, p := range proxies {
		kind := ""
		if p.Kind() == V2X.KindGroup {
			if v, ok := p.(V2X.Reporter); ok {
				kind = v.Info().Type
				switch kind {
				case "selector":
					kind = "select"
				case "urltest":
					kind = "url-test"
				}
			}
		}
		if kind == "" {
			continue
		}
		if r.groups[kind] == nil {
			r.groups[kind] = &stat{}
		}
		r.groups[kind].add(true, nil)
	}
	r.fakeIP = "off"
	if s := cur.Load(); s != nil && s.names != nil && s.names.pool != nil {
		r.fakeIP = "v2"
	}
	return r
}

func (r v2Report) String() string {
	var b strings.Builder
	fmt.Fprintf(&b, "[V2] summary (%s) nodes: %s | groups: %s | fakeip=%s",
		r.stage, describeStats(r.nodes), describeStats(r.groups), r.fakeIP)
	return b.String()
}

func describeStats(m map[string]*stat) string {
	if len(m) == 0 {
		return "none"
	}
	kinds := make([]string, 0, len(m))
	for k := range m {
		kinds = append(kinds, k)
	}
	sort.Strings(kinds)
	parts := make([]string, 0, len(kinds))
	for _, k := range kinds {
		s := m[k]
		part := fmt.Sprintf("%s v2=%d unavailable=%d", k, s.v2, s.unavailable)
		if len(s.options) > 0 {
			opts := make([]string, 0, len(s.options))
			for o := range s.options {
				opts = append(opts, o)
			}
			sort.Strings(opts)
			for i, o := range opts {
				opts[i] = fmt.Sprintf("%s=%d", o, s.options[o])
			}
			part += " [" + strings.Join(opts, " ") + "]"
		}
		parts = append(parts, part)
	}
	return strings.Join(parts, "; ")
}

// protocolKinds is the closed list of node types the summary names; anything else is "other", so a type string taken from a
// subscription never reaches the log.
var protocolKinds = map[string]bool{
	"ss": true, "ssr": true, "vmess": true, "vless": true, "trojan": true, "hysteria": true, "hysteria2": true, "tuic": true,
	"anytls": true, "socks5": true, "http": true, "tailscale": true, "wireguard": true, "snell": true, "mieru": true, "ssh": true,
	"sudoku": true, "masque": true, "trusttunnel": true, "openvpn": true, "zerotier": true, "easytier": true, "shadowquic": true,
	"gost-relay": true,
}

func protocolOf(typ string) string {
	if protocolKinds[typ] {
		return typ
	}
	return "other"
}
