package engine

import "strings"

// IMP1: a local YAML source is a node source like a subscription whose content is not downloaded: the file's `proxies:`
// block as the app stored it (provider configuration `localSources`, carried to the core in the secrets map under the
// source's id, because the nodes hold passwords). Its nodes are named `<original name> · <id>` and parsed by the same
// code as a subscription body, so duplicates, entries mihomo refuses and `dialer-proxy` nodes are left out and counted
// the same way. A source without content, or with none usable, is empty (its groups are hollow and block): it never
// fails a start or an apply, which would take the whole proxy down for one stale file. A source whose content is the empty
// string has no nodes by design and reports no error; one whose key is missing (its content was lost) reports a parse error.

type parsedLocal struct {
	id      string
	content *subContent
	err     error
}

// parseLocalSources reads every local source of the profile from secrets. Pure: no I/O.
func parseLocalSources(prof *Profile, secrets map[string]string) []parsedLocal {
	if prof == nil {
		return nil
	}
	out := make([]parsedLocal, 0, len(prof.LocalSources))
	for _, ls := range prof.LocalSources {
		text, ok := secrets[ls.ID]
		if ok && strings.TrimSpace(text) == "" {
			// Present and empty: a source that has no nodes by design (a file that only brought providers and groups).
			out = append(out, parsedLocal{id: ls.ID})
			continue
		}
		if !ok {
			out = append(out, parsedLocal{id: ls.ID, err: &subParseError{"the subscription is empty"}})
			continue
		}
		content, err := parseSubscription(ls.ID, []byte(text))
		out = append(out, parsedLocal{id: ls.ID, content: content, err: err})
	}
	return out
}

func localSubNodes(list []parsedLocal) []subNodes {
	out := make([]subNodes, 0, len(list))
	for _, l := range list {
		sn := subNodes{id: l.id}
		if l.content != nil {
			sn.nodes = l.content.nodes
		}
		out = append(out, sn)
	}
	return out
}

// localStatuses reports each source like a subscription (nodes by their original name, protocol and host:port; never a
// credential). dropped counts, per id, the nodes left out because their name is a group's.
func localStatuses(list []parsedLocal, dropped map[string]int) []SubscriptionStatus {
	out := make([]SubscriptionStatus, 0, len(list))
	for _, l := range list {
		st := SubscriptionStatus{ID: l.id}
		if l.err != nil {
			st.Error, st.Reason = subErrParse, l.err.Error()
		}
		if l.content != nil {
			st.Skipped = l.content.skipped
			st.Duplicates = l.content.duplicates + dropped[l.id]
			st.Nodes = len(l.content.nodes) - dropped[l.id]
			for _, n := range l.content.nodes {
				st.NodeList = append(st.NodeList, listedNode(originalName(n.Name, l.id), n))
			}
			if st.Error == "" && st.Duplicates > 0 {
				st.Error, st.Reason = subErrDuplicateName, "nodes with a repeated name were left out"
			}
		}
		out = append(out, st)
	}
	return out
}
