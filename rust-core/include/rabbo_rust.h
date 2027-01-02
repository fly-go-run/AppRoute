// The one C contract between Rabbo's hosts, its Rust core and its
// Tailscale backend (docs/specs/ABI1-single-c-contract.md). ar_* functions
// are the core's (rust-core); Ar* functions are the Tailscale backend's,
// implemented by rust-tailnet.
// scripts/check-abi.py checks every implementation against this file.
#pragma once
#include <stdbool.h>
#include <stdint.h>
#include <stddef.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct ArCore ArCore;
typedef struct ArSources ArSources;

// ---- Callbacks a host passes to the core ----

// A tailnet dial: the Tailscale backend's ArTsDial. Returns a connected fd,
// or a negative value.
typedef int (*ArTailnetDial)(uint64_t tailnet, const char *host, uint16_t port, int udp);
// A MagicDNS lookup in the tailnet's peer cache: the backend's ArTsDNS.
// 0 means outside the tailnet, negative means unavailable.
typedef int (*ArTailnetDns)(uint64_t tailnet, const uint8_t *query, int length, uint8_t *out, int capacity);
// The desktop line probe: the backend's ArMacLine.
typedef int (*ArLineProbe)(uint32_t ip, uint16_t port, uint8_t flags, uint8_t *out, int capacity);

// ---- Extensible option structs ----
// The caller sets struct_size to sizeof(the struct). Later versions only
// append fields; an absent or zero field keeps the earlier behaviour. The
// core accepts a larger struct only when the bytes it does not know are
// all zero. The struct and its strings are borrowed for the call only.
// Callbacks are kept: the core calls tailnet_dial and tailnet_dns (with
// tailnet as their context) from its worker threads until a later
// ar_core_apply replaces them or ar_core_stop returns, and line_probe until
// ar_core_stop returns; a flow planned before an apply may still dial
// through the earlier pair. A call in progress (a blocking dial or probe)
// is not waited for and may return after that. So the functions must stay
// callable for the life of the process (the backend's exported Ar*
// functions are), and a tailnet the backend has since closed must be
// answered with an error, never with a crash.

// The core keeps the Mac transparent proxy's desktop state: readiness,
// the line probe and per-question routing of the system's DNS flows.
#define AR_CORE_DESKTOP 1u

typedef struct ArCoreOptions {
    uint32_t struct_size;
    uint32_t flags;               // AR_CORE_DESKTOP; start only
    // Start only. The host's trusted absolute directory: a cold start follows
    // the nodes renamed there while the core was off (PL2-M1), then the core
    // keeps its Fake-IP journal, rule caches, manual selections and today's
    // traffic in it. NULL: none. Required with AR_CORE_DESKTOP.
    const char *home;
    // Start only. The host's sources (ar_sources_open); home is then their
    // directory and must be NULL or the same path. NULL: none.
    const ArSources *sources;
    // 0: no tailnet, the two callbacks are not read. Otherwise tailnet_dial
    // is required and tailnet_dns optional (NULL: no MagicDNS in the core).
    uint64_t tailnet;
    ArTailnetDial tailnet_dial;
    ArTailnetDns tailnet_dns;
    ArLineProbe line_probe;       // Start only, with AR_CORE_DESKTOP; may be NULL.
} ArCoreOptions;

#define AR_FLOW_RULES 0u
#define AR_FLOW_STRICT 1u
// Native override limited to restoring a known fake IP for a direct app.
#define AR_FLOW_DIRECT_RESTORE 2u
// Desktop DNS routed per question: TCP to port 53, or UDP on a desktop core.
#define AR_FLOW_DNS_BY_QUERY 4u

typedef struct ArFlowOptions {
    uint32_t struct_size;
    uint32_t mode;                // AR_FLOW_*
    // The app's identity, UTF-8, required ("" when unknown).
    const char *process;
    const char *path;
    const char *user;
    uint64_t token;               // ar_core_events grouping; 0: none
    // The address the OS resolved for a split-DNS name. Only DIRECT may dial
    // it; an unusable hint is ignored. TCP reads only hint_ip (the name is
    // its host). UDP scopes the hint to the numeric endpoint
    // hint_ip:hint_port, never to the socket.
    const char *hint_host;        // UDP only, else NULL
    const char *hint_ip;
    uint16_t source_port;
    uint16_t hint_port;           // UDP only, else 0
    uint32_t reserved;            // 0
    // Optional, borrowed only for the open call. Initialize to zero.
    // On OS failure receives its errno. Validation and policy errors have no errno.
    int *open_errno;
} ArFlowOptions;

// ---- Lifecycle ----

// UTF-8 strings are required (use "" for unknown identity), borrowed only
// during each call. options NULL: a plain start. NULL on error.
ArCore *ar_core_start(const char *json, const ArCoreOptions *options);
// Atomic, 0 or -1. Only the tailnet fields of options are read, the others
// must be zero. options NULL or tailnet 0: no tailnet. A core with sources
// fills in "sourceUrls" first.
int ar_core_apply(const ArCore *, const char *json, const ArCoreOptions *options);
// Before stopping the host: wake outstanding preview and diagnose requests,
// and let a source download (ar_core_apply, "refreshSources") give up; each
// of them then fails. Every later one fails at once.
void ar_core_stop_inspections(const ArCore *);
// Interrupt an in-progress source apply while gathering and suppress downloads
// on subsequent applies until reset. A retained UI core stays usable.
void ar_core_source_cache_only(const ArCore *, bool enabled);
// Stop once, after all concurrent API calls return. Closes live flows.
void ar_core_stop(ArCore *);

// ---- Strings and documents ----

void ar_string_free(char *);
// Offline document management. Pass UTF-8 (empty for missing). Free result with ar_string_free.
// "applyRenames" (PL2-M1): doc = a profile (appProfile), raw = the moves
// {"old":"new"} of {"op":"nodeRenames"}, extra = "" or a JSON array of the
// node names that exist now. Returns {"profile","moved","count"}: each chain's
// node and via, each group's members and initial moved; save it when count > 0.
// "localNodeNames": names of local proxies (qualified by source id).
// "sourceNode": raw = {"target","id"}, extra = one cached proxy for
// subscriptions only. Returns {"fields","kind","editable","revision"}.
// "changeSourceNode": same plus {"revision","action","fields"} (changed
// fields only). Actions: edit, rename, delete, copy. Returns {"document"}
// or {"error":code}. Treat both replies as credentials.
// Manual nodes (the document's "shareLinks", one link per line) and
// subscriptions (src/document/manual.rs); refusals answer {"error":code}:
// "manualNodes" -> {"nodes":[{"name","type","link"}],"skipped","taken"};
// "previewLinks" / "addLinks" raw = pasted text -> rows new / duplicate /
// unsupported / invalid / subscription (a row without a node carries the
// pasted "line"), or {"document","added"};
// "replaceLink" raw = link, "renameNode" raw = name, extra = the node's name;
// "removeNodes" raw = JSON array of names; "subscribe" raw = URL, extra = ""
// or {"name","interval"}; "editSubscription" raw = id, extra =
// {"name","url","interval"}; "removeLocalSource" raw = id; "nodeReferences"
// raw = a node's name -> {"rules":[{"type","payload"}],"entries":[landing
// node]}, what deleting it breaks. A renamed node's
// references in the profile and the rules move with it.
char *ar_document(const char *op, const char *doc, const char *raw, const char *password, const char *extra, const char *version);
// Offline policy check. Returns node count, -1 for a rejected configuration,
// or -2 when it has manual links and every one of them was skipped.
// With "sourceUrls" (PL2-M3) it checks what stands without the sources'
// bodies: those subscriptions left out, each external rule set from
// "ruleSources" as one entry that matches nothing.
int ar_core_check_sources(const char *json, size_t *skipped);

// ---- Control ----

// Host-only editor. One cached subscription proxy by qualified name, including
// credentials. Never log or forward through REST. Free with ar_string_free.
char *ar_subscription_node(const ArCore *core, const char *name);
// Bounded local JSON control API. Caller frees the returned string using ar_string_free.
// {"op":"persistError"} answers true when the home's Fake-IP journal could
// not be read; the core runs on without it.
// PL2-M2: with a home the core counts today's direct and proxy bytes per
// local day, keeps 30 days and writes them itself. {"op":"trafficDays"}
// answers {"today":{"date","direct","proxy"},"days":[...]}. The day boundary
// is "timeZone" in the configuration or in a network request: an IANA name,
// seconds east of UTC, or {"name":...,"offset":...}; a network request with
// only "timeZone" changes nothing else. Without one, the system's.
// {"op":"network","interface":<index>,"keepalive":<seconds>} sets the
// physical interface and TCP keepalive of that core's own sockets (PL1-P3).
// AG1: {"op":"previewCandidate","config":<as ar_core_apply's>,"selections":
// {group:member},"flows":[{"host","port","network","process","path","user",
// "strict","after":{"user","strict"}}]} compiles the configuration beside
// the one in effect and answers where each flow (at most 256) goes now and
// would go: {"flows":[{"from","to"}],"groups":[{"group","from","to"}],
// "missingTargets","missingSources"}, a route as ar_core_preview reports it
// or null if unknown. "after" holds what the host's app policies change.
// Publishes, saves, downloads and dials nothing. NULL for a configuration
// an apply would refuse.
char *ar_core_control(const ArCore *core, const char *request);
// Authenticated loopback only. Returns actual bound port (0 means failure).
uint16_t ar_core_listen(const ArCore *core, uint16_t port, const char *secret);
// Change a manual group without replacing the whole configuration. With a
// selections store (PL2-M1) the choice is saved first; -1 if it cannot be.
// The core applies saved choices to every later configuration, following
// renamed nodes; a choice whose group or member is missing stays saved.
// It also remembers the endpoints of the nodes the profile's groups and
// chains name: a cold start on that store (ar_core_start with a home or
// sources, the router) follows a node renamed while it was off, or by an
// update the host has not saved, before groups and chains are built;
// {"op":"nodeRenames"} reports such moves too.
// {"op":"restoreSelections","selections":{group:member}} merges a host's
// choices made while the core was off (or saved by its older versions); one
// whose member is missing leaves its group on the default meanwhile.
int ar_core_select(const ArCore *, const char *group, const char *member);
// Returns required capacity including the terminating NUL. A null or
// undersized buffer is left untouched. Returns 0 on failure.
size_t ar_core_status(const ArCore *, char *out, size_t capacity);
// Drop cached records, retaining the live fake-IP mappings. Network
// changes also invalidate per-destination UDP routes.
void ar_core_clear_cache(const ArCore *, bool network_changed);
// TUN only. 0 = normal, 1 = warning, 2 = critical.
void ar_core_tun_pressure(const ArCore *, uint8_t level);
// Callback gets a borrowed UTF-8 event on a worker thread. Do not re-enter.
// Keep the callback valid through stop. The token groups UDP destinations.
typedef void (*ArEventHook)(uint64_t, const char *);
void ar_core_events(const ArCore *, uint64_t generation, ArEventHook);

// ---- Sources (PL2-M3) ----
// The core owns subscription and rule sources. dir: the host's private
// absolute directory (subscription cache, rust-rule-cache, sources.v1.json).
// key: NULL, or key_len == 32 bytes that seal subscription bodies; the core
// keeps it in memory only. The configuration names each subscription's URL in
// "sourceUrls" ({id: url}) and each external rule set's in "ruleSources";
// the core fills in the bodies. Never put a URL anywhere else.
// ar_core_start with these sources reads the cache, downloads what has none,
// leaves out a subscription without a usable body (NULL if no node is left)
// and starts a core that then refreshes in the background and answers
// {"op":"sources"} and {"op":"refreshSources","ids":[...]}. The same store
// keeps the manual selections (PL2-M1). The handle may be freed after.
ArSources *ar_sources_open(const char *dir, const uint8_t *key, size_t key_len);
// Android fallback for a 32-byte key that could not be persisted. Sealed
// bodies and choices are isolated until the last reference is released.
// The Fake-IP journal, traffic and public rule sets retain their normal home.
ArSources *ar_sources_open_temporary(const char *dir, const uint8_t *key, size_t key_len);
// Cancel a cold start waiting on downloads, including a start not yet entered.
// The host retains the handle through this call. Use a fresh handle to retry.
void ar_sources_cancel_start(const ArSources *);
void ar_sources_free(ArSources *);
// Read-only import of a host's older cache, before a start (importing again
// changes nothing): {"subscriptions":[{"id","url","body","updatedAt","usage"}],
// "ruleSets":[{"name","url","behavior","format","body","updatedAt"}]}; usage
// ({"used","total","expire"}) is optional. A body the cache can use is kept;
// one it cannot (none, damaged, another key) is replaced and read back, and
// its usage saved unless the store has one. Returns the number written, -1
// when an entry or the usage could not be written or read back: the host
// keeps its older cache then.
int ar_sources_import(const ArSources *, const char *json);
// The host committed a document without any source (no core runs on it):
// removes the subscription and rule caches and sources.v1.json in dir, never
// the manual choices, traffic or Fake-IP journal. 0, or -1 on error. With a
// core running, the host confirms each committed document with
// {"op":"cleanSources"} instead: until then the cache of the sources it
// replaced is kept, so a rollback finds it.
int ar_sources_clear(const char *dir);

// ---- Flows ----

// TCP: caller owns the returned blocking fd. -1 on invalid input, when the
// core cannot take the flow, or for a strict flow that would go out directly.
// A route that blocks is not an error: the peer closes. Dial is async, a later
// failure closes the peer. No automatic fallback. AR_FLOW_DNS_BY_QUERY only
// for port 53.
int ar_core_open_tcp(const ArCore *, const char *host, uint16_t port, const ArFlowOptions *);
// UDP: caller owns a blocking Unix SOCK_DGRAM fd. Each message uses Rabbo
// UDPWire framing (SOCKS address + port + payload, without RSV or FRAG).
// Each destination is routed independently under the supplied identity.
// Send {0} before closing. Core sends {0, reason} on a best-effort basis.
// Reason 0 = normal, 2 = strict mode prevents direct, 3 = aborted.
// Returns -1 on invalid identity or allocation failure.
// AR_FLOW_DNS_BY_QUERY only on a desktop core.
int ar_core_open_udp(const ArCore *, const ArFlowOptions *);
// Local DNS only. Returns 0 when the host should use its regular resolver.
size_t ar_core_local_dns(const ArCore *, const uint8_t *query, size_t length, uint8_t *out, size_t capacity);
// Mac only. IPv4 as a host-order integer. 1 managed, 0 foreign, -1 unavailable.
int ar_core_fake_ip_claim(const ArCore *, uint32_t ip);
// Optional DNS resolution, no destination dial. Returns NULL if unresolved
// or invalid. Free the returned UTF-8 JSON with ar_string_free.
char *ar_core_preview(const ArCore *, const char *host, uint16_t port, const char *process, const char *path, const char *user, bool udp, bool strict, bool resolve);
// Native BP1/BP2 handoff only. Empty host means by address. Only a "direct"
// outcome permits handoff. NULL keeps the flow for routing or sniffing.
char *ar_core_handoff_preview(const ArCore *, const char *host, const char *ip, uint16_t port, const char *process, const char *path, const char *user, bool udp);

// ---- Probes ----
// Independent immutable node snapshot. May outlive its core. Run and
// release it once. Negative values are failure codes, positive values ms.
typedef struct ArProbe ArProbe;
ArProbe *ar_core_probe(const ArCore *, const char *name);
ArProbe *ar_link_probe(const char *link);
int ar_probe_run_and_free(ArProbe *);

// ---- TUN ----
// The platform owns the tunnel device and routes. Each batch contains
// [4 or 6][uint32 LE length][IP packet], repeated up to 64 times / 512 KiB.
typedef struct ArTun ArTun;
ArTun *ar_tun_start(const ArCore *, uint16_t mtu, const char *process, const char *path, const char *user, bool strict);
// Returns packet count, 0 for backpressure (nothing accepted), -1 on error.
int ar_tun_inject(const ArTun *, const uint8_t *batch, size_t size);
// Single reader. Buffer >= mtu+5. Returns bytes, 0 on timeout, -1 on failure.
// Wait is capped at 1000 ms, except UINT32_MAX waits until data or cancel.
int ar_tun_read(const ArTun *, uint8_t *batch, size_t capacity, uint32_t wait_ms);
// Cancel wakes the reader. Join all callers before stop, then stop the core.
void ar_tun_cancel(const ArTun *);
void ar_tun_stop(ArTun *);
// Optional platform policy for new TUN flows. Arguments are protocol (6 or
// 17), source bytes and port, destination bytes and port, and IP size (4/16).
// Return 0 for rules, 1 for proxy-only, any other value to deny. Function
// pointer must remain valid for the whole core lifetime. Do not re-enter.
typedef int (*ArOwnerHook)(int, const uint8_t *, uint16_t, const uint8_t *, uint16_t, size_t);
int ar_core_set_owner(const ArCore *, ArOwnerHook);
// Borrow an existing nonblocking L3 TUN fd (no utun / packet-info
// prefix). The core duplicates it and never changes the caller's flags.
typedef struct ArAttached ArAttached;
ArAttached *ar_tun_attach_fd(const ArCore *, int fd, uint16_t mtu, const char *process, const char *user, bool strict);
bool ar_tun_active(const ArAttached *);
void ar_tun_detach(ArAttached *);

// ---- HTTP modules' web requests ----
// Only in a core built with HTTP modules. The caller consumes each non-NULL
// reply exactly once with finish, off its lifecycle lock; finish waits up to
// 9 s. Free the result with ar_string_free.
typedef struct ArWebReply ArWebReply;
ArWebReply *ar_module_web_begin(const ArCore *, const char *request);
char *ar_module_web_finish(ArWebReply *);

// ---- Tailscale backend (rust-tailnet) ----
// The host drives it by generation (tailnet id) and hands ArTsDial, ArTsDNS
// and ArMacLine to the core as callbacks. 1 means success where an int is
// returned, unless stated.
int ArTsCheck(const char *settings);
int ArTsConfigure(uint64_t generation, const char *home, const char *settings);
void ArTsStop(uint64_t generation);
char *ArTsStatus(uint64_t generation, int full);
void ArTsFree(char *value);
int ArTsAction(uint64_t generation, int action);
void ArTsRebind(uint64_t generation);
void ArTsNetwork(uint64_t generation, int asleep);
int ArTsDial(uint64_t generation, const char *host, uint16_t port, int udp);
int ArTsDNS(uint64_t generation, const uint8_t *query, int length, uint8_t *out, int capacity);
// Android only: the default network's LinkProperties, NULL when offline.
void ArTsAndroidLink(const char *link);
// macOS only: the ICMP line probe and its cache.
int ArMacLine(uint32_t ip, uint16_t port, uint8_t flags, uint8_t *out, int capacity);
void ArMacClearLines(void);
#ifdef __cplusplus
}
#endif
