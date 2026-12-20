// C API of the native AppRoute core (libapproutecore.a). Hand-written because the header cgo generates
// uses a type clang modules cannot import; the signatures mirror core/main.go. All strings are UTF-8.
// Strings returned by the core are owned by the caller and must be released with AppRouteCoreFree.
#ifndef APPROUTECORE_H
#define APPROUTECORE_H

#ifdef __cplusplus
extern "C" {
#endif

// Replaces nodes, rules and the routing profile of the running core in one validated step; everything is checked before
// anything is swapped, so on error the running version stays. Only the rules changed: groups and rule-set providers are
// kept. Nodes or groups changed: groups are rebuilt (unchanged nodes keep their objects and connections, each select
// group's choice is restored when still valid, else its profile `initial`). A rule-set provider is reused when its
// definition is equal; new sets start from their local file (cache or snapshot), retired ones are closed. Returns NULL
// on success, otherwise an error message. If `resultOut` is not NULL it is set on success to a JSON object:
//   {"missingTargets":["name"],            app-policy targets that name no group or node (route to REJECT)
//    "groupIssues":[{"group":"x","reason":"no-match"|"bad-filter"}],   profile groups without members (hidden, blocking)
//    "ruleSets":[{"name":"x","entries":N,"updatedAt":unixMillis,"error":"download"|"parse"}],
//    "subscriptions":[{"id":"x","nodes":N,"used":bytes,"total":bytes,"expire":unixSeconds,"updatedAt":unixMillis,
//                      "error":"download"|"parse"|"apply"|"cache"|"no-url"|"duplicate-name","reason":"...","duplicates":N,"skipped":N,
//                      "nodeList":[{"name":"original name","type":"vless","server":"host:port"}]}],  name, protocol and host:port only: no credential or URL
//    "dnsAtNextStart":true}                the profile's systemDNSDomains changed; they apply at the next start
// Empty members are omitted. AppRouteCoreStatus carries the same ruleSets / groupIssues / subscriptions / dnsAtNextStart
// while running, plus "traffic":{"day":"yyyy-MM-dd","proxy":bytes,"direct":bytes}: today's bytes through the core
// (node vs DIRECT inside the core), persisted in the home directory's traffic.json (OV1b).
// `secretURLs` is the provider configuration's secretURLs, a JSON object id -> URL (a subscription's URL is the entry of
// its id in the profile's `subscriptions`; such a URL can carry a token and is never logged, reported or put in an error;
// the same map carries, by id, the YAML of the profile's `localSources` (the nodes of an imported Clash file, with passwords)
// and the URLs `secret:<id>` rule sets refer to, with the same care):
// NULL keeps the current ones, "" or "{}" clears them. A subscription that is new to the core is downloaded and parsed
// before anything else (not under the core's lock); if that fails the call fails with the reason and nothing changes.
char *AppRouteCoreApply(const char *shareLinks, const char *rules, const char *profile, const char *secretURLs,
                        char **resultOut);

// Reads a Clash configuration (YAML text) and writes the candidate it yields to *resultOut as JSON (engine.ClashAnalysis):
//   {"localYAML":"proxies:...","nodes":[{"name","type","server"}],"providers":[{"id","name","url","interval"}],
//    "groups":[<profile groups>],"ruleSets":[<profile rule sets; a URL with userinfo or a query is "secret:<id>">],
//    "secrets":{"<id>":"url"},"rules":["..."],"hasMatch":bool,"renamed":{"from":"to"},
//    "unsupported":[{"kind","item","reason","detail","count"}],"ignored":["dns",...],"probeOptions":bool}
// `localID` is the id the local source will have (its nodes are named `<name> · <localID>`; providers get `<localID>-p<n>`,
// secret rule-set URLs `<localID>-r<n>`). Pure: no running core and no download needed. The result holds secrets (node
// passwords, URLs with tokens): it is for the app only. Returns NULL on success, otherwise a fixed text that quotes nothing
// of the file.
char *AppRouteCoreAnalyzeClash(const char *yaml, const char *localID, char **resultOut);

// Downloads a rule set the owner is about to add (RS1) through the running core's update path and writes what it is to
// *resultOut as JSON (engine.RuleSetProbe): {"format":"yaml|text|mrs|list","behavior":"domain|ipcidr|classical","entries":n,
// "policy":"REJECT"?,"list":{"entries","withPolicy","policies","unsupported","notMeaningful","optionsDropped","samples"}?}.
// `behavior` and `format` are the owner's corrections ("" = detect). Changes no state; the address may hold a token and is
// never logged. Returns NULL on success, otherwise a fixed text that quotes neither the address nor the content.
char *AppRouteCoreProbeRuleSet(const char *address, const char *behavior, const char *format, char **resultOut);

// Refreshes one subscription now: download, parse, publish as a full candidate through the same validated step as
// AppRouteCoreApply, then write its cache. Blocks for the download (20 s at most). Returns NULL on success, otherwise a
// content-free error message (the running nodes and the cache stay). Also runs by itself every `interval` seconds.
char *AppRouteCoreRefreshSubscription(const char *id);

// Replaces the routing rules of the running core: nodes, groups, the selected node and open connections are kept.
// Returns NULL on success, otherwise an error message (the previous rules stay active). If `missingOut` is not NULL
// it is set to the app-policy targets that name no group or node (newline-separated) or NULL; those policies route to
// REJECT. App-policy rules are the ones after the "# 应用策略（由 AppRoute 生成）" line.
char *AppRouteCoreReload(const char *rules, char **missingOut);

// Replaces the imported nodes of the running core in place from new share links (validated like AppRouteCoreStartOwned).
// Nodes whose definition did not change keep their proxy objects and open connections; the selected node in 节点选择
// survives when it still exists (else 自动选择); nodes that disappeared are removed and their connections closed.
// Returns NULL on success, otherwise an error message (the previous nodes and rules stay active). If `missingOut` is
// not NULL it is set to the app-policy targets that name no group or node afterwards (newline-separated) or NULL;
// those policies route to REJECT.
char *AppRouteCoreUpdateNodes(const char *shareLinks, char **missingOut);

// Small JSON object: {"running":true|false}, plus "error" (the redacted reason the last start failed) when there is one
// and, while running with a profile, "ruleSets", "groupIssues", "subscriptions" and "dnsAtNextStart" (as in AppRouteCoreApply's result).
// Always non-NULL; release with AppRouteCoreFree.
char *AppRouteCoreStatus(void);

// Missing policy targets of the last start or reload (newline-separated), or NULL if none.
char *AppRouteCoreMissingTargets(void);

// Lifecycle tokens prevent cancelled/late callbacks from stopping or starting a newer core.
// StartOwned builds native nodes, groups and rules; it stops the previous core first.
// A failed start leaves it stopped. Rule sets load from cache or the read-only bundled snapshot;
// missing local rule data fails without waiting for a download. Errors omit URLs.
unsigned long long AppRouteCoreReserveGeneration(void);
void AppRouteCoreCancelGeneration(unsigned long long generation);
// `secretURLs`: as for AppRouteCoreApply (NULL or "" = none). A subscription whose cache is missing starts with no nodes
// (the groups that use them are hollow and block) and its first download runs in the background.
char *AppRouteCoreStartOwned(unsigned long long generation, const char *homeDir, const char *shareLinks,
                            const char *rules, const char *profile, const char *snapshotDir, const char *secretURLs,
                            int controllerPort, const char *controllerSecret);
void AppRouteCoreStopOwned(unsigned long long generation);

// Sends the Go runtime's crash output (stack traces) to path. Returns the mtime (Unix seconds) of a crash log that was
// not reported before, 0 if none, -1 if the file cannot be set up.
long long AppRouteCoreSetupCrashLog(const char *path);

// Records the connectivity (0 online, 1 offline, 2 asleep) before a core starts, so the providers' first health checks
// already see it. A running core is told with AppRouteCoreNetworkEvent.
void AppRouteCoreSetNetworkState(int connectivity);

// The connectivity (0 online, 1 offline, 2 asleep) and what changed against the last online state before the outage or
// sleep (0 same, 1 minor, 2 interfaces, 3 major). Offline and asleep close nothing and suspend the automatic node checks.
// Back online: minor refreshes DNS; same closes UDP associations and refreshes DNS (node sessions only after an outage of
// over 60 s); interfaces also closes the connections whose local address is gone; major closes everything. After an
// outage a quiet window with a direct readiness probe comes first, then the groups are checked and failed or overdue
// downloads retried. Without a running core the connectivity is only recorded. Returns a content-free summary for the log;
// free it with AppRouteCoreFree.
char *AppRouteCoreNetworkEvent(int connectivity, int change);

// Clears the DNS caches and makes the system resolver re-read its server list; connections, node sessions and a recovery in progress
// are untouched (the DNS-only step of a minor network change). For a service DNS configuration that changed (IN1). No core: nothing.
void AppRouteCoreRefreshDNS(void);

// Enhanced mode (E0). Chooses what the next AppRouteCoreStartOwned builds: mode 0 the plain DNS service (the default), 1 the
// fake-ip service (fake IPs are issued and flows to them restored), 2 the same pool without issuing: flows to a fake IP
// issued earlier are still restored (or fail with "fake-ip-missing"), AppRouteCoreDNSExchange answers nothing. `fakeRange`
// is the IPv4 range ("" = "198.18.0.1/16"). Remembered until changed, a running core is not touched. Returns NULL on
// success, otherwise an error message.
char *AppRouteCoreSetEnhancedMode(int mode, const char *fakeRange);

// The choices the owner made in the app while AppRoute was off, as a JSON object of group name -> member name (NULL or "" =
// none). The next AppRouteCoreStartOwned applies them over the stored choices before its first flow; a member the group does not
// list is ignored. Remembered until a start succeeds (then cleared; a retry of a failed start still applies them), a running core is not touched. Returns NULL on
// success, otherwise an error message.
char *AppRouteCoreSetPendingSelections(const char *selections);

// Answers one DNS query message (wire format, without the TCP length prefix) with the core's fake-ip service: A -> a fake
// IP, AAAA / HTTPS / SVCB -> empty NOERROR, use-application-dns.net -> NXDOMAIN. Returns 0 with the response in
// *respOut / *respLen (release *respOut with AppRouteCoreFree), or 1 when the query is not answered with a fake (any other
// type, the core is not running or does not issue fakes (mode 0 or 2), or the message is unreadable): forward it unchanged.
int AppRouteCoreDNSExchange(const unsigned char *query, int queryLen, unsigned char **respOut, int *respLen);

// Hands one TCP flow to the core. Returns a connected, blocking-mode Unix socket descriptor for the caller
// (bytes written travel to the destination under the rules' policy, bytes read come back), or -1 with *errOut set.
// `host` is a hostname or an IP literal. `process` is the executable's basename (PROCESS-NAME), `processPath` its
// full path (PROCESS-PATH-WILDCARD), `bundleID` the bundle or signing identifier (IN-USER). An IPv6 link-local literal
// with its interface ("fe80::1%en0") keeps the zone for DIRECT (rules still see the plain address); such a flow never
// goes through a proxy node (failure "refused", reason "link-local-via-proxy"). Any other zoned literal loses its zone.

// Same, with a caller-chosen synthetic source port (1...65535) and flow token. The port only has to be unique among
// live core connections: it is free again as soon as the connection has ended, independent of event delivery; if it is
// still live the call returns -1 with *errOut == "source port in use" and the caller picks another. The token is
// echoed in the connection's events (the caller joins events to its flows by it). If too many end events are
// undelivered the call fails with "event backlog full".

// Same, with a per-flow flags bitmask (unknown bits are ignored):
//   bit 0 (1) strict: the app is in strict mode. The flow never leaves DIRECT: the DIRECT adapter refuses a strict
//   connection on every dial (a select group set to DIRECT by hand, also while the core retries; a nested group; a rule
//   pointing at DIRECT) and the flow ends with failure "strict-direct". REJECT stays REJECT.
//   bit 1 (2) direct: the flow leaves DIRECT without matching rules (SpecialProxy DIRECT). Used for a flow to a fake IP
//   whose app is set to 直连 or while routing is paused; the host is still restored from the fake pool. Combined with
//   strict the call fails with "strict and direct flags cannot be combined".
// A flow to a fake IP (enhanced mode) is turned back into its domain; when the mapping is gone the connection is not dialled
// and ends with failure "dns" and reason "fake-ip-missing".

// Same, with the address the system resolved for a flow the app opened by host name (`systemAddr`, an IP literal; NULL or ""
// when there is none). The core dials it instead of resolving the name only for a DIRECT connection to a host under an
// intranet suffix (IN1): never for an IP destination, a proxy, a fake IP or 198.18.0.0/15, nor any other DIRECT dial. A failed
// dial of the hint is final (no retry, no resolving the name another way).
int AppRouteCoreOpenTCPWithHint(const char *host, int port, const char *process, const char *processPath,
                                const char *bundleID, int srcPort, unsigned long long flowToken, unsigned int flags,
                                const char *systemAddr, char **errOut);

// Replaces the split-DNS zones (IN1): a JSON array of domain strings, the match domains of the network's supplemental
// resolvers (reverse zones and "local" are dropped). A non-strict DNS query on port 53 for a name under a zone, or under an
// intranet suffix of the profile, is forwarded unchanged to the destination the app sent it to. Cheap and safe at any time,
// also while no core runs; replay it before every start. Returns 1 when the set changed, 0 when it did not, -1 for
// unreadable JSON.
int AppRouteCoreSetSplitDNSZones(const char *zonesJSON);

// Hands one UDP flow to the core (U1). Returns a SOCK_DGRAM Unix socket descriptor (blocking mode; the caller sets what it
// needs) or -1 with *errOut set. `srcPort` (1...65535, unique among live core connections) and `flowToken` play the roles
// they have for AppRouteCoreOpenTCPWithHint, so do `flags` (bit 0 strict: no exit through DIRECT; bit 1 direct: every
// destination goes to DIRECT without matching rules) and the events (one per association when its rule is known, one final
// event when the flow ends; "failure" may be "udp-unsupported" or "quic-blocked" besides the TCP kinds).
//
// Every message on the descriptor is one datagram. Data:  byte 0 = address type (1 IPv4, 3 domain, 4 IPv6), the address
// (4 bytes | 1 length byte + name | 16 bytes), the port (2 bytes, big endian), then the payload (may be empty).
//   app -> core: the destination the app sent the datagram to (a name, an IP, or a fake IP of enhanced mode). A link-local
//   IPv6 address with its interface is sent as a name, the literal "fe80::1%en0" (see AppRouteCoreOpenTCPWithHint).
//   core -> app: the source of a reply, always an IP; a destination that was a fake IP is reported as that fake IP. A reply
//   from a zoned link-local peer is the same literal as a name.
// Close: byte 0 = 0, optionally followed by a reason byte. app -> core: a single zero drains pending writes; a reason byte aborts immediately. core -> app: the core ended it;
// reason 0 normal (idle 300 s, core stopped), 1 refused (UDP/443 whose policy is a proxy: the client should fall back to
// TCP), 2 unreachable (strict flow at DIRECT), 3 aborted. A descriptor that is closed without a close message also ends
// the flow, but is only noticed on a read (or after the idle time), so send the close message first.
// Datagrams up to 65535 payload bytes are carried; a larger or truncated message is dropped (counted). The core matches the
// rules for every new destination of the flow on its own goroutine (nothing blocks the call or the descriptor), keeps one
// association per exit, and drops datagrams whose policy is REJECT or whose node cannot carry UDP, counting them.
// A full descriptor shows as ENOBUFS on send: drop the datagram.
// `hostname` supplies the system hostname for the initial IP and port; only datagrams to that exact peer may
// use the name to match rules. DNS and fake-IP destinations keep their own name handling.
int AppRouteCoreOpenUDPWithHint(const char *process, const char *processPath, const char *bundleID, int srcPort,
                               unsigned long long flowToken, unsigned int flags, const char *hostname,
                               const char *initialIP, int initialPort, char **errOut);

// Where a flow to host:port would go under the current rules, without dialling and without a tracker (no use is counted
// for a group). `network` is "tcp" or "udp"; `host` a name (a sniffed host, say), an IP or a fake IP, which is restored first.
// On success returns NULL and sets *resultOut to
//   {"rule":"InUser","payload":"com.x","candidateChain":["group","node"],"outcome":"direct"|"proxy"|"reject"|"udp-unsupported"}
// (outermost group first; the final node of an automatic group may differ at the real dial). May resolve DNS when an IP
// rule needs it. Otherwise returns an error message. Release both strings with AppRouteCoreFree.
char *AppRouteCorePreviewRoute(const char *host, int port, const char *network, const char *process,
                               const char *processPath, const char *bundleID, unsigned int flags, char **resultOut);

// BP1, BP2: asks whether the current rules send a flow of `network` ("tcp" or "udp") to host:port straight to DIRECT, so the
// extension may leave it to the system. Never waits and does no I/O: the engine lock is only tried, and no name is looked up,
// sniffed or restored. With a `host` (the name the app used) `ip` is the address the system resolved for it ("" when unknown) and
// only the dial hint; with an empty `host`, or one that is an address literal, `ip` is the destination. TCP eligible for
// TLS or HTTP sniffing returns 0 so a name can still affect the rules. Otherwise the address fills the IP rules.
// Returns 1 and sets *resultOut to
// {"rule":"GeoSite","payload":"cn","chain":["DIRECT"],"mode":"direct"} (mode only for the outbound mode's MATCH; free the string
// with AppRouteCoreFree) only when the route is literal DIRECT or select groups currently on DIRECT. Returns 0 for everything
// else: a node, REJECT, a url-test / fallback group anywhere, a rule that would need a lookup, a fake, benchmark-range or
// unspecified address, a start or apply in progress, a core that is not running. The flow is not strict (no flags).
int AppRouteCoreMatchDirect(const char *host, const char *ip, int port, const char *network, const char *process,
                            const char *processPath, const char *bundleID, char **resultOut);

// Walks a TCP destination along the route the rules pick for an app and says which step failed (DG1,
// docs/specs/DG1-diagnose.md). On success returns NULL and sets *resultOut to the JSON of AppRouteCorePreviewRoute plus
//   "steps":[{"step":"dns"|"node"|"target","outcome":"ok"|"by-node"|"failed"|"timeout"|"unreachable"|"handshake"|"refused"|
//             "tls"|"http5xx","ms":N,"detail":"403"}]
// dns: the core's resolver for a DIRECT route ("by-node" for a proxy route, which has the node resolve the name); node: the
// dial to the exit (and the entry of a chain); target: the connection to host:port, then for 443 a TLS handshake with the name
// as SNI and for 80 / 443 an HTTP HEAD (any HTTP answer is "ok", "detail" is the status; 5xx is "http5xx"). The first failing
// step ends the list. "steps" is empty when the rules close the flow (outcome "reject" / "strict-direct"): nothing is dialled.
// `flags` as for AppRouteCoreOpenTCPWithHint (a strict flag is enforced on every dial). It never falls back to DIRECT, creates no
// tracker and emits no event (nothing is counted or recorded) and does not log the host. `timeoutMs` bounds the whole call (0 or
// above 15000: 15 s; each step gets 5 s). Blocks until done. Otherwise returns an error message. Release both strings with
// AppRouteCoreFree.
char *AppRouteCoreDiagnose(const char *host, int port, const char *process, const char *processPath, const char *bundleID,
                           unsigned int flags, int timeoutMs, char **resultOut);

// Tests share links that are not in any configuration (NT1, the add sheet's 测试). `request` is {"links":["..."]} (at most 64
// links of at most 16 KB); on success returns NULL and sets *resultOut to
//   {"results":[{"index":0,"ms":86},{"index":1,"failure":"timeout"}]}
// one entry per link, in order. Each link is converted like AppRouteCoreUpdateNodes does, built into an outbound that is not part
// of the running configuration, measured with a URL test (https://www.gstatic.com/generate_204, 5 s) and closed. At most 4 run at
// once. "failure" is "timeout", "refused", "offline", "dns", "auth", "handshake", "invalid" (not a node the core can build) or
// "unknown". Needs the running core; returns an error message otherwise. Not counted in today's traffic. The links are
// credentials and are never logged. Release both strings with AppRouteCoreFree.
char *AppRouteCoreTestNodes(const char *request, char **resultOut);

// Receives the core's decision for each connection opened with AppRouteCoreOpenTCPWithHint, as one JSON object per call:
//   {"token":N,"port":N,"at":unixMillis,"rule":"IN-USER","rulePayload":"com.x","chain":["group","node"],
//    "upload":N,"download":N,"failure":"timeout","elapsedMs":N,"host":"example.com","dstIP":"93.184.216.34","closed":true}
// "rule"/"rulePayload"/"chain" are present once the core's decision was observed (outermost group first, final node or
// DIRECT/REJECT last), "upload"/"download" only on the final event, "closed":true only on the final event. A connection
// that is still open when its rule is known reports once without "closed", then once when it ends; a connection that
// ends before anything was observed reports only {"token","port","at","closed"}. The final event is never dropped (rule
// events may be, under backlog). "failure" is on the final event of a connection that never reached its destination:
// "offline" (no route / network down), "refused", "timeout", "auth" (node handshake rejected), "dns", "rejected"
// (the rule's policy is REJECT), "strict-direct" (a strict flow whose policy resolves to DIRECT, never dialled) or
// "unknown"; "elapsedMs" (time spent dialing) accompanies a failed dial (not "rejected"). "host" is the destination
// name the core sniffed (TLS SNI / HTTP Host) for a flow opened with an IP only (or the domain a fake IP was turned
// back into), "dstIP" that original IP; both are omitted when nothing was sniffed. "reason" ("fake-ip-missing") accompanies
// a "dns" failure of an unmapped fake IP. "dns" ("core" | "doh" | "fake" | "forward") marks a flow to a DNS server address (port 53 and
// an IP) whose queries the core answers itself instead of sending them through a proxy (docs/specs/DNS1-port53-hijack.md):
// "core" = the core's resolver, "doh" = DoH through the route (strict flows; "chain" is the route at the latest query; for "core" and "fake" it is the route's
// chain too, but nothing is carried by its node),
// "fake" = enhanced mode, "forward" = a non-strict query for an intranet name or a split-DNS zone sent unchanged to the
// resolver the app chose (IN1); the final event also has "dnsAnswered" / "dnsFailed" (queries answered / SERVFAIL after a failure),
// and "failure":"dns" with "reason":"dns-answer-failed" when nothing was answered (kind "strict-direct" for a strict flow
// whose route is DIRECT). Never a query name. Never a raw error. A failed dial keeps "rule"/"rulePayload"/"chain" (the chain is
// where it went, as far
// as known). The callback is invoked on one dedicated
// thread, one call at a time, and `json` is only valid during the call. Pass NULL to remove the handler.
typedef void (*AppRouteCoreEventHandler)(const char *json);
void AppRouteCoreSetEventHandler(AppRouteCoreEventHandler handler);

// Built-in Tailscale (profile "tailscale": {"enabled":true,"hostname":"..."}; docs/specs/TS-tailscale.md). The core runs one
// node, the outbound "Tailscale", while the switch is on; its identity lives in <core home>/tailscale.
//
// AppRouteCoreTailscaleStatus returns a JSON object (release it with AppRouteCoreFree):
//   {"enabled":bool,"state":"stopped"|"needs-login"|"needs-approval"|"starting"|"running"|"expired","tailnet":"..",
//    "suffix":"..","hostname":"..","ips":["100.x",".."],"peers":[{"name":"nas","ips":["100.x"],"online":true,"os":"linux"}],
//    "problem":"start-failed","authURL":"https://.."}
// "enabled" is false, with state "stopped", when the core has no node. "authURL" is a one-time login link: it appears only
// here, only while the state is needs-login or expired; nothing else (the core status, logs, events, errors) carries it.
// The core status (AppRouteCoreStatus) has a "tailscale" object of the same shape without peers and without "authURL".
char *AppRouteCoreTailscaleStatus(void);
// Start an interactive login (like `tailscale up`): the link arrives in AppRouteCoreTailscaleStatus. Returns NULL on
// success, else an error message (release it with AppRouteCoreFree): "tailscale is off" when the core has no node.
char *AppRouteCoreTailscaleLogin(void);
// Log the device out of the tailnet (its node key is dropped). Same return convention.
char *AppRouteCoreTailscaleLogout(void);
// Drop and re-establish the node's control connection. Same return convention.
char *AppRouteCoreTailscaleReconnect(void);

void AppRouteCoreFree(char *p);

// Mobile / PacketTunnel (iOS) C API: user-space gVisor TUN bridge, memory/keepalive tuning, anti-loop interface
// binding, system DNS injection, strict destination matcher, and Jetsam runtime telemetry.
// Packed packet batch wire format (both directions): repeated [uint8 proto (4|6)][uint32 little-endian len][bytes].
typedef void (*AppRouteCoreTUNWriteBatchHandler)(const unsigned char *packed, int totalLen);
char *AppRouteCoreTUNStart(int mtu, const char *dnsIPv4, const char *dnsIPv6, int fakeIP, int filterAAAA,
                           AppRouteCoreTUNWriteBatchHandler handler);
void AppRouteCoreTUNStop(void);
void AppRouteCoreTUNInjectBatch(const unsigned char *packed, int totalLen);
void AppRouteCoreSetMobileTuning(int memLimitMiB, int gogc, int keepAliveIdleSec);
void AppRouteCoreFreeOSMemory(void);
char *AppRouteCoreRelieveMemoryPressure(void); // release with AppRouteCoreFree
void AppRouteCoreSetDefaultInterface(const char *ifName);
char *AppRouteCoreSetSystemDNS(const char *serversJSON);
char *AppRouteCoreSetStrictDestinations(const char *jsonConfig);
// Like AppRouteCoreApply, with a validated strict destination list published at commit.
char *AppRouteCoreApplyMobile(const char *shareLinks, const char *rules, const char *profile,
                              const char *secretURLs, const char *strict, char **resultOut);
char *AppRouteCoreMobileRuntimeStats(void);

#ifdef __cplusplus
}
#endif

#endif
