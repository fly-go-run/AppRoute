// Command approutecore is built as a C archive (-buildmode=c-archive); see scripts/build-core.sh.
// This file only adapts the C ABI to the engine package. All logic and tests live in engine/.
package main

/*
#include <stdint.h>
#include <stdlib.h>

typedef void (*approute_event_fn)(const char *json);
static inline void approute_call_event(approute_event_fn fn, const char *json) { fn(json); }
*/
import "C"

import (
	"encoding/json"
	"strings"
	"time"
	"unsafe"

	"github.com/fly-go-run/AppRoute/core/engine"
)

func main() {}

func setErr(errOut **C.char, err error) {
	if errOut != nil {
		*errOut = C.CString(err.Error())
	}
}

// AppRouteCoreApply replaces nodes, rules and the routing profile of the running core in one validated step (see
// engine.Apply). secretURLs is the provider configuration's secretURLs as a JSON object (id -> URL; the subscriptions'
// URLs): NULL keeps the current ones, an empty string or {} clears them. Returns NULL on success, else an error string (the
// running version stays; a subscription that is new to the core is downloaded first and a failure rejects the call). If
// resultOut is not NULL it receives, on success, a JSON object {"missingTargets":[...],"groupIssues":[{"group","reason"}],
// "ruleSets":[{"name","entries","updatedAt","error"}],"subscriptions":[{"id","nodes","used","total","expire","updatedAt",
// "error","reason","duplicates","skipped"}],"dnsAtNextStart":bool} (empty members omitted; never a URL or share link).
// Free both strings with AppRouteCoreFree.
//
//export AppRouteCoreApply
func AppRouteCoreApply(shareLinks, rules, profile, secretURLs *C.char, resultOut **C.char) *C.char {
	var secrets map[string]string
	if secretURLs != nil {
		parsed, err := engine.ParseSecretURLs(C.GoString(secretURLs))
		if err != nil {
			return C.CString(err.Error())
		}
		secrets = parsed
	}
	res, err := engine.ApplyWithSecrets(C.GoString(shareLinks), C.GoString(rules), C.GoString(profile), secrets)
	if err != nil {
		return C.CString(err.Error())
	}
	if resultOut != nil {
		data, _ := json.Marshal(res)
		*resultOut = C.CString(string(data))
	}
	return nil
}

// AppRouteCoreAnalyzeClash reads a Clash configuration (IMP1) and reports the candidate it yields as JSON in *resultOut
// (engine.ClashAnalysis): the usable nodes, proxy-providers as subscriptions, groups, rule sets, rules and a list of what
// is not imported. Pure: it needs no running core and starts no download. The result holds secrets (node passwords,
// URLs with tokens) and is for the app only. Returns NULL on success, else a fixed error text that quotes nothing of the
// file. Free both strings with AppRouteCoreFree.
//
//export AppRouteCoreAnalyzeClash
func AppRouteCoreAnalyzeClash(yamlText, localID *C.char, resultOut **C.char) *C.char {
	analysis, err := engine.AnalyzeClash([]byte(C.GoString(yamlText)), C.GoString(localID))
	if err != nil {
		return C.CString(err.Error())
	}
	data, err := json.Marshal(analysis)
	if err != nil {
		return C.CString("the analysis could not be encoded")
	}
	if resultOut != nil {
		*resultOut = C.CString(string(data))
	}
	return nil
}

// AppRouteCoreProbeRuleSet downloads a rule set the owner is about to add (RS1) through the running core's update path and
// reports what it is as JSON in *resultOut (engine.RuleSetProbe: format, behavior, entry count and, for a Shadowrocket / Surge
// list, what reading it did). behavior and format are the owner's corrections ("" = detect). Changes no state. The address may
// carry a token: it is never logged and no error quotes it. Returns NULL on success, else a fixed error text. Free both strings
// with AppRouteCoreFree.
//
//export AppRouteCoreProbeRuleSet
func AppRouteCoreProbeRuleSet(address, behavior, format *C.char, resultOut **C.char) *C.char {
	probe, err := engine.ProbeRuleSet(C.GoString(address), C.GoString(behavior), C.GoString(format))
	if err != nil {
		return C.CString(err.Error())
	}
	data, err := json.Marshal(probe)
	if err != nil {
		return C.CString("the rule set could not be read")
	}
	if resultOut != nil {
		*resultOut = C.CString(string(data))
	}
	return nil
}

//export AppRouteCoreReserveGeneration
func AppRouteCoreReserveGeneration() C.ulonglong { return C.ulonglong(engine.ReserveGeneration()) }

//export AppRouteCoreCancelGeneration
func AppRouteCoreCancelGeneration(generation C.ulonglong) {
	engine.CancelGeneration(uint64(generation))
}

// AppRouteCoreStartOwned starts the core for a generation reserved with AppRouteCoreReserveGeneration, from the share
// links, rules and routing profile (empty profile and snapshotDir = none) and the provider configuration's secretURLs
// (JSON object id -> URL, may be NULL or empty = none). If the generation was cancelled or overtaken before or during the start, nothing keeps running
// and the error is "core start superseded".
//
//export AppRouteCoreStartOwned
func AppRouteCoreStartOwned(generation C.ulonglong, homeDir, shareLinks, rules, profile, snapshotDir, secretURLs *C.char, controllerPort C.int, controllerSecret *C.char) *C.char {
	secrets, err := engine.ParseSecretURLs(C.GoString(secretURLs))
	if err != nil {
		return C.CString(err.Error())
	}
	_, err = engine.StartOwned(uint64(generation), engine.Options{
		HomeDir: C.GoString(homeDir), ShareLinks: C.GoString(shareLinks), Rules: C.GoString(rules),
		Profile: C.GoString(profile), SnapshotDir: C.GoString(snapshotDir), SecretURLs: secrets,
		ControllerPort: int(controllerPort), ControllerSecret: C.GoString(controllerSecret),
	})
	if err != nil {
		return C.CString(err.Error())
	}
	return nil
}

// AppRouteCoreRefreshSubscription refreshes one subscription now (download, parse, publish as a full candidate, write the
// cache) and blocks for it, up to the download timeout. Returns NULL on success, else a content-free error string; the
// running nodes and the cache stay on failure (the status carries the kind). Free the string with AppRouteCoreFree.
//
//export AppRouteCoreRefreshSubscription
func AppRouteCoreRefreshSubscription(id *C.char) *C.char {
	if err := engine.RefreshSubscription(C.GoString(id)); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

//export AppRouteCoreStopOwned
func AppRouteCoreStopOwned(generation C.ulonglong) { engine.StopOwned(uint64(generation)) }

// AppRouteCoreSetupCrashLog sends the Go runtime's crash output to path. Returns the modification time (Unix seconds)
// of a crash log nobody has been told about yet, else 0; -1 if the file cannot be set up.
//
//export AppRouteCoreSetupCrashLog
func AppRouteCoreSetupCrashLog(path *C.char) C.longlong {
	unreported, err := engine.SetupCrashLog(C.GoString(path))
	if err != nil {
		return -1
	}
	if unreported.IsZero() {
		return 0
	}
	return C.longlong(unreported.Unix())
}

// AppRouteCoreReload swaps the routing rules of the running core without touching nodes, groups, the selected node
// or open connections. Returns NULL on success, else an error string (the previous rules stay active). If missingOut
// is not NULL it receives the app-policy targets that name no group or node (newline-separated, or NULL if none);
// those policies route to REJECT. Free both strings with AppRouteCoreFree.
//
//export AppRouteCoreReload
func AppRouteCoreReload(rules *C.char, missingOut **C.char) *C.char {
	missing, err := engine.Reload(C.GoString(rules))
	if err != nil {
		return C.CString(err.Error())
	}
	if missingOut != nil {
		*missingOut = nil
		if len(missing) > 0 {
			*missingOut = C.CString(strings.Join(missing, "\n"))
		}
	}
	return nil
}

// AppRouteCoreUpdateNodes replaces the imported nodes of the running core in place from new share links (same validation
// as AppRouteCoreStartOwned): unchanged nodes keep their proxy objects and open connections, the selected node in 节点选择
// survives when it still exists, nodes that disappeared are removed and their connections closed. Returns NULL on
// success, else an error string (the previous nodes and rules stay active). If missingOut is not NULL it receives the
// app-policy targets that name no group or node afterwards (newline-separated, or NULL if none); those policies route
// to REJECT. Free both strings with AppRouteCoreFree.
//
//export AppRouteCoreUpdateNodes
func AppRouteCoreUpdateNodes(shareLinks *C.char, missingOut **C.char) *C.char {
	missing, err := engine.UpdateNodes(C.GoString(shareLinks))
	if err != nil {
		return C.CString(err.Error())
	}
	if missingOut != nil {
		*missingOut = nil
		if len(missing) > 0 {
			*missingOut = C.CString(strings.Join(missing, "\n"))
		}
	}
	return nil
}

// AppRouteCoreStatus returns a small JSON object, {"running":true|false} plus "error" (the redacted reason the last
// start failed; absent when there is none). Free it with AppRouteCoreFree.
//
//export AppRouteCoreStatus
func AppRouteCoreStatus() *C.char { return C.CString(engine.Status()) }

// AppRouteCoreMissingTargets returns the missing policy targets of the last start or reload (newline-separated),
// or NULL if there are none. Free it with AppRouteCoreFree.
//
//export AppRouteCoreMissingTargets
func AppRouteCoreMissingTargets() *C.char {
	missing := engine.MissingTargets()
	if len(missing) == 0 {
		return nil
	}
	return C.CString(strings.Join(missing, "\n"))
}

// AppRouteCoreSetNetworkState records the connectivity (0 online, 1 offline, 2 asleep) before a core starts, so the
// providers' first health checks already see it; a running core is told with AppRouteCoreNetworkEvent. Cheap and safe at
// any time.
//
//export AppRouteCoreSetNetworkState
func AppRouteCoreSetNetworkState(connectivity C.int) {
	engine.PresetNetworkState(networkStateOf(connectivity))
}

// AppRouteCoreSetSplitDNSZones replaces the split-DNS zones: a JSON array of domain strings, the match domains of the network's
// supplemental resolvers (reverse zones and "local" are dropped). A non-strict DNS query for a name under one of them (or under
// an intranet suffix) is forwarded to the resolver the querier chose. Cheap and safe at any time, also before a core starts;
// the extension replays it before every start. Returns 1 when the set changed, 0 when it did not, -1 for unreadable JSON.
//
//export AppRouteCoreSetSplitDNSZones
func AppRouteCoreSetSplitDNSZones(zonesJSON *C.char) C.int {
	var zones []string
	if zonesJSON != nil {
		if err := json.Unmarshal([]byte(C.GoString(zonesJSON)), &zones); err != nil {
			return -1
		}
	}
	if engine.SetSplitDNSZones(zones) {
		return 1
	}
	return 0
}

// AppRouteCoreRefreshDNS clears the core's DNS caches and makes its system resolver re-read the server list, without touching
// connections, node sessions or a recovery in progress (the DNS-only step of a minor network change). The extension calls it when a
// service's DNS configuration changed (a VPN's split resolver came, went or moved). Does nothing while no core runs.
//
//export AppRouteCoreRefreshDNS
func AppRouteCoreRefreshDNS() { engine.NetworkDNSChanged() }

// AppRouteCoreNetworkEvent tells the core the connectivity (0 online, 1 offline, 2 asleep) and what changed against the last
// online state before an outage or sleep (0 same, 1 minor, 2 interfaces, 3 major). Going offline or asleep closes nothing
// and suspends the automatic node checks. Coming back: a minor change only refreshes DNS; same closes the UDP associations
// and refreshes DNS (node sessions only after an outage of over 60 s); interfaces also closes the connections whose local
// address no longer exists; major closes everything. After an outage a quiet window and a direct readiness probe come first,
// then every url-test and fallback group is checked and failed or overdue downloads are retried. While no core runs the
// connectivity is only recorded. Returns a short summary for the log (counts only); free it with AppRouteCoreFree.
//
//export AppRouteCoreNetworkEvent
func AppRouteCoreNetworkEvent(connectivity, change C.int) *C.char {
	return C.CString(engine.NetworkEvent(networkStateOf(connectivity), engine.NetworkChange(change)))
}

func networkStateOf(connectivity C.int) engine.NetworkState {
	switch connectivity {
	case 1:
		return engine.NetOffline
	case 2:
		return engine.NetAsleep
	}
	return engine.NetOnline
}

// AppRouteCoreOpenTCPWithHint hands one app TCP flow to the core (see approutecore.h), with the address the system resolved
// for a flow the app opened by host name (an IP literal, or NULL / "" when there is none). The core dials it instead of
// resolving the name only for a DIRECT connection to a host under an intranet suffix (docs/specs/IN1-intranet-and-split-dns.md).
//
//export AppRouteCoreOpenTCPWithHint
func AppRouteCoreOpenTCPWithHint(host *C.char, port C.int, process, processPath, bundleID *C.char, srcPort C.int, flowToken C.ulonglong, flags C.uint, systemAddr *C.char, errOut **C.char) C.int {
	if srcPort <= 0 || srcPort > 65535 {
		setErr(errOut, errPort)
		return -1
	}
	return openTCPHint(host, port, process, processPath, bundleID, uint16(srcPort), uint64(flowToken), engine.Flags(flags), systemAddr, errOut)
}

func openTCP(host *C.char, port C.int, process, processPath, bundleID *C.char, srcPort uint16, token uint64, flags engine.Flags, errOut **C.char) C.int {
	return openTCPHint(host, port, process, processPath, bundleID, srcPort, token, flags, nil, errOut)
}

func openTCPHint(host *C.char, port C.int, process, processPath, bundleID *C.char, srcPort uint16, token uint64, flags engine.Flags, systemAddr *C.char, errOut **C.char) C.int {
	if port <= 0 || port > 65535 {
		setErr(errOut, errPort)
		return -1
	}
	hint := ""
	if systemAddr != nil {
		hint = C.GoString(systemAddr)
	}
	fd, err := engine.OpenTCPWithHint(C.GoString(host), uint16(port), engine.Identity{
		Process:     C.GoString(process),
		ProcessPath: C.GoString(processPath),
		User:        C.GoString(bundleID),
	}, srcPort, token, flags, hint)
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return C.int(fd)
}

// AppRouteCoreOpenUDP hands one app UDP flow to the core. It returns the Swift side of a SOCK_DGRAM socket pair (every
// message is one datagram with an address header, see approutecore.h and engine/udp.go), or -1 with *errOut set. srcPort
// (1...65535, unique among live core connections) and flowToken play the roles they have in AppRouteCoreOpenTCPWithHint,
// as does the flags bitmask (bit 0 strict, bit 1 direct).
//
//export AppRouteCoreOpenUDP
func AppRouteCoreOpenUDP(process, processPath, bundleID *C.char, srcPort C.int, flowToken C.ulonglong, flags C.uint, errOut **C.char) C.int {
	return AppRouteCoreOpenUDPWithHint(process, processPath, bundleID, srcPort, flowToken, flags, nil, nil, 0, errOut)
}

//export AppRouteCoreOpenUDPWithHint
func AppRouteCoreOpenUDPWithHint(process, processPath, bundleID *C.char, srcPort C.int, flowToken C.ulonglong, flags C.uint, hostname, initialIP *C.char, initialPort C.int, errOut **C.char) C.int {
	if srcPort <= 0 || srcPort > 65535 || initialPort < 0 || initialPort > 65535 {
		setErr(errOut, errPort)
		return -1
	}
	fd, err := engine.OpenUDPWithHint(engine.Identity{
		Process:     C.GoString(process),
		ProcessPath: C.GoString(processPath),
		User:        C.GoString(bundleID),
	}, uint16(srcPort), uint64(flowToken), engine.Flags(flags), C.GoString(hostname), C.GoString(initialIP), uint16(initialPort))
	if err != nil {
		setErr(errOut, err)
		return -1
	}
	return C.int(fd)
}

// AppRouteCorePreviewRoute answers where a flow to host:port would go, without dialling anything: a JSON object
// {"rule":"InUser","payload":"com.x","candidateChain":["group","node"],"outcome":"direct|proxy|reject|udp-unsupported"}
// in *resultOut (free it with AppRouteCoreFree). network is "tcp" or "udp". Returns NULL on success, else an error string
// (free it too).
//
//export AppRouteCorePreviewRoute
func AppRouteCorePreviewRoute(host *C.char, port C.int, network, process, processPath, bundleID *C.char, flags C.uint, resultOut **C.char) *C.char {
	if port <= 0 || port > 65535 {
		return C.CString(errPort.Error())
	}
	preview, err := engine.PreviewRoute(C.GoString(host), uint16(port), C.GoString(network), engine.Identity{
		Process:     C.GoString(process),
		ProcessPath: C.GoString(processPath),
		User:        C.GoString(bundleID),
	}, engine.Flags(flags))
	if err != nil {
		return C.CString(err.Error())
	}
	if resultOut != nil {
		data, _ := json.Marshal(preview)
		*resultOut = C.CString(string(data))
	}
	return nil
}

// AppRouteCoreMatchDirect asks whether the current rules send a flow of `network` ("tcp" or "udp") to host:port straight to
// DIRECT (BP1, BP2), so the extension may leave it to the system. It never waits and does no I/O: the engine lock is only tried,
// no name is looked up, sniffed or restored. With a `host`, `ip` (the address the system resolved for it, "" when unknown) is only
// the dial hint; with an empty `host` (or one that is an address literal) `ip` is the destination. TCP eligible for
// TLS or HTTP sniffing returns 0 so a name can still affect the rules. Otherwise the address fills the IP rules. Returns
// 1 and sets *resultOut to {"rule":"GeoSite","payload":"cn","chain":["DIRECT"],"mode":"direct"} (free it with AppRouteCoreFree)
// only for a route that is literal DIRECT or select groups currently on DIRECT; 0 for everything else (a node, REJECT, a
// url-test / fallback group anywhere, a rule that needs a lookup, a fake or unspecified address, a lock in use, a core that is
// not running).
//
//export AppRouteCoreMatchDirect
func AppRouteCoreMatchDirect(host, ip *C.char, port C.int, network *C.char, process, processPath, bundleID *C.char, resultOut **C.char) C.int {
	if port <= 0 || port > 65535 {
		return 0
	}
	match, ok := engine.MatchDirect(C.GoString(network), C.GoString(host), C.GoString(ip), uint16(port), engine.Identity{
		Process:     C.GoString(process),
		ProcessPath: C.GoString(processPath),
		User:        C.GoString(bundleID),
	})
	if !ok {
		return 0
	}
	if resultOut != nil {
		data, _ := json.Marshal(match)
		*resultOut = C.CString(string(data))
	}
	return 1
}

// AppRouteCoreDiagnose walks a TCP destination along the route the rules pick for an app and says which step failed (DG1,
// docs/specs/DG1-diagnose.md): the JSON of AppRouteCorePreviewRoute plus "steps":[{"step":"dns|node|target","outcome":"ok|by-node|
// failed|timeout|unreachable|handshake|refused|tls|http5xx","ms":N,"detail":"403"}]. It dials through the matched adapter exactly as
// AppRouteCoreOpenTCPWithHint would (strict flag, exit constraint, chained entries), never falls back to DIRECT, creates no tracker
// and emits no event (nothing is counted or recorded), and does not log the host. timeoutMs bounds the whole call (0 or more than
// 15000: 15 s). Free *resultOut with AppRouteCoreFree. Returns NULL on success, else an error string (free it too).
//
//export AppRouteCoreDiagnose
func AppRouteCoreDiagnose(host *C.char, port C.int, process, processPath, bundleID *C.char, flags C.uint, timeoutMs C.int, resultOut **C.char) *C.char {
	if port <= 0 || port > 65535 {
		return C.CString(errPort.Error())
	}
	diagnosis, err := engine.Diagnose(C.GoString(host), uint16(port), engine.Identity{
		Process:     C.GoString(process),
		ProcessPath: C.GoString(processPath),
		User:        C.GoString(bundleID),
	}, engine.Flags(flags), time.Duration(timeoutMs)*time.Millisecond)
	if err != nil {
		return C.CString(err.Error())
	}
	if resultOut != nil {
		data, _ := json.Marshal(diagnosis)
		*resultOut = C.CString(string(data))
	}
	return nil
}

// AppRouteCoreTestNodes tests share links that are not in any configuration (NT1): `request` is {"links":["..."]}, the answer in
// *resultOut {"results":[{"index":0,"ms":86},{"index":1,"failure":"timeout"}]} with one entry per link, in order. The links are
// credentials: nothing here logs them. Returns NULL on success, else an error string (free both with AppRouteCoreFree).
//
//export AppRouteCoreTestNodes
func AppRouteCoreTestNodes(request *C.char, resultOut **C.char) *C.char {
	result, err := engine.RunNodeTestsJSON(C.GoString(request))
	if err != nil {
		return C.CString(err.Error())
	}
	if resultOut != nil {
		*resultOut = C.CString(result)
	}
	return nil
}

// AppRouteCoreSetEnhancedMode chooses what the next AppRouteCoreStartOwned builds: mode 0 the plain DNS service, 1 the fake-ip
// service of enhanced mode (fake IPs are issued and restored), 2 the same pool without issuing (flows to a fake IP issued
// earlier are still restored, no new fake is answered). fakeRange is the IPv4 range ("" = 198.18.0.1/16). It does not
// touch a running core and is remembered until changed. Returns NULL on success, else an error string (free it with
// AppRouteCoreFree).
//
//export AppRouteCoreSetEnhancedMode
func AppRouteCoreSetEnhancedMode(mode C.int, fakeRange *C.char) *C.char {
	if err := engine.SetEnhancedMode(engine.EnhancedMode(mode), C.GoString(fakeRange)); err != nil {
		return C.CString(err.Error())
	}
	return nil
}

// AppRouteCoreSetPendingSelections hands the core the choices the owner made while AppRoute was off, as a JSON object of
// group name -> member name (NULL or empty = none), for the next AppRouteCoreStartOwned to apply before its first flow. A member
// the group does not list is ignored. It does not touch a running core. They are kept until a start succeeds (a failed start's
// retry still applies them) and then cleared, so a later restart never replays them over newer choices. Returns NULL on success, else an error string (free it with AppRouteCoreFree).
//
//export AppRouteCoreSetPendingSelections
func AppRouteCoreSetPendingSelections(selections *C.char) *C.char {
	var m map[string]string
	if text := C.GoString(selections); text != "" {
		if err := json.Unmarshal([]byte(text), &m); err != nil {
			return C.CString("invalid pending selections")
		}
	}
	engine.SetPendingSelections(m)
	return nil
}

// AppRouteCoreDNSExchange answers one DNS query message (wire format, no TCP length prefix) with the core's fake-ip
// service. Returns 0 and a response in *respOut / *respLen (free it with AppRouteCoreFree), or 1 when the query is not
// answered with a fake (not A / AAAA / HTTPS / SVCB, a core that is not running or was not started in enhanced mode,
// or an unreadable message): the caller forwards the original query unchanged.
//
//export AppRouteCoreDNSExchange
func AppRouteCoreDNSExchange(query *C.uchar, queryLen C.int, respOut **C.uchar, respLen *C.int) C.int {
	if query == nil || queryLen <= 0 || respOut == nil || respLen == nil {
		return 1
	}
	resp, err := engine.DNSExchange(C.GoBytes(unsafe.Pointer(query), queryLen))
	if err != nil || len(resp) == 0 {
		return 1
	}
	*respOut = (*C.uchar)(C.CBytes(resp))
	*respLen = C.int(len(resp))
	return 0
}

// AppRouteCoreSetEventHandler registers the callback that receives the core's decision for each connection, as one
// JSON object per call (see engine.Event). The callback runs on a single dedicated thread, one call at a time, and the
// string is only valid during the call. NULL removes the handler.
//
//export AppRouteCoreSetEventHandler
func AppRouteCoreSetEventHandler(fn C.approute_event_fn) {
	if fn == nil {
		engine.SetEventHandler(nil)
		return
	}
	engine.SetEventHandler(func(ev engine.Event) {
		s := C.CString(ev.JSON())
		C.approute_call_event(fn, s)
		C.free(unsafe.Pointer(s))
	})
}

// AppRouteCoreTailscaleStatus is the built-in Tailscale node's status as JSON (see approutecore.h). It is the only place
// the login URL appears. Free it with AppRouteCoreFree.
//
//export AppRouteCoreTailscaleStatus
func AppRouteCoreTailscaleStatus() *C.char { return C.CString(engine.TailscaleStatus()) }

// AppRouteCoreTailscaleLogin starts an interactive login. NULL on success, else an error string (free it).
//
//export AppRouteCoreTailscaleLogin
func AppRouteCoreTailscaleLogin() *C.char { return errString(engine.TailscaleLogin()) }

// AppRouteCoreTailscaleLogout logs the device out of the tailnet. NULL on success, else an error string (free it).
//
//export AppRouteCoreTailscaleLogout
func AppRouteCoreTailscaleLogout() *C.char { return errString(engine.TailscaleLogout()) }

// AppRouteCoreTailscaleReconnect re-establishes the node's control connection. NULL on success, else an error string (free it).
//
//export AppRouteCoreTailscaleReconnect
func AppRouteCoreTailscaleReconnect() *C.char { return errString(engine.TailscaleReconnect()) }

func errString(err error) *C.char {
	if err == nil {
		return nil
	}
	return C.CString(err.Error())
}

//export AppRouteCoreVersion
func AppRouteCoreVersion() *C.char { return C.CString(engine.Version) }

//export AppRouteCoreFree
func AppRouteCoreFree(p *C.char) { C.free(unsafe.Pointer(p)) }
