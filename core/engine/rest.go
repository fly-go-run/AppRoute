package engine

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	V2X "github.com/fly-go-run/AppRoute/V2/exit"
)

// The REST controller (V2-R9 S2a, docs/specs/V2-R9-standalone.md): the 7 endpoints the app uses and nothing else, with the
// JSON the app decodes (App/Logic/ControllerClient.swift, ControllerModels.swift, LiveConnections.swift). It listens on
// 127.0.0.1 only and wants the Bearer secret on every request. Proxies, groups and rule sets are read from the published
// snapshot (one cur.Load per request); connections only through ConnSource.
//
//	GET  /version                      {"version"}
//	GET  /proxies                      {"proxies": {name: entry}}; GET /proxies/{name} is one entry
//	PUT  /proxies/{group}              {"name": member} -> 204
//	GET  /proxies/{node}/delay         ?url=&timeout=&expected= -> {"delay": ms}; 504 when the time ran out
//	GET  /proxies/{node}/line          ?refresh=0|1 -> {"line", "isp", "rtt", "stations", "measuredAt"} (LR1, line.go); 400: no line
//	GET  /proxies/{node}/quality       ?samples=&delayUrl=&downloadUrl=&maxBytes=&downloadTimeout= -> stability + download speed (LR2, quality.go); 400: not a proxy node
//	GET  /connections                  {"connections", "uploadTotal", "downloadTotal"}
//	GET  /traffic/summary              {"uploadTotal", "downloadTotal", "count"}
//	GET  /traffic/minute               the latest sealed minute {"from", "to" (Unix ms), "partial", "rows"}; 204 before the first seal
//	GET  /providers/rules              {"providers": {name: {name, ruleCount, updatedAt, ...}}}
//	PUT  /providers/rules/{name}       downloads, then answers -> 204

// connectionSource is where /connections reads from: the engine's connection registry (connreg.go).
var connectionSource = func() ConnSource { return theConns }

type restServer struct {
	srv  *http.Server
	addr net.Addr
	done chan struct{} // closed when Serve has returned
}

var (
	restMu      sync.Mutex
	restRunning *restServer
)

// startREST listens on 127.0.0.1:port before it returns, so a caller that has seen it succeed can connect. A second call
// replaces the first server (the caller stops one before starting the next, so this only guards a misuse).
func startREST(port int, secret string) error {
	return startRESTAddr("", port, secret)
}

var (
	restReloadFn      atomic.Pointer[func() error]
	restStaticUI      atomic.Pointer[http.Handler]
	restAvailability  atomic.Pointer[func() any]
	restConfigSummary atomic.Pointer[func() any]
	restStartedAt     atomic.Int64
	restBasePath      atomic.Pointer[string]
	restDeviceNames   atomic.Pointer[func() map[string]string]
	restTProxyUDP     atomic.Pointer[func() any]
	restConflicts     atomic.Pointer[func() any]
	restRouterMode    atomic.Pointer[func(string) error]
)

// SetRouterModeHandler registers the callback for PUT /router/mode ({"mode": "rule" | "global" | "direct"}); the router
// stores the mode and reloads. nil removes it.
func SetRouterModeHandler(fn func(mode string) error) {
	if fn == nil {
		restRouterMode.Store(nil)
		return
	}
	restRouterMode.Store(&fn)
}

// SetRESTBasePath lets the controller also answer under a path prefix (e.g. "/approute" behind a reverse proxy that
// forwards the full path). Requests without the prefix keep working. "" or "/" turns it off.
func SetRESTBasePath(p string) {
	p = strings.TrimRight(strings.TrimSpace(p), "/")
	if p == "" {
		restBasePath.Store(nil)
		return
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	restBasePath.Store(&p)
}

// stripRESTBasePath removes the configured prefix from r's path, if r is under it.
func stripRESTBasePath(r *http.Request) {
	bp := restBasePath.Load()
	if bp == nil {
		return
	}
	p := r.URL.Path
	if p != *bp && !strings.HasPrefix(p, *bp+"/") {
		return
	}
	rest := p[len(*bp):]
	if rest == "" {
		rest = "/"
	}
	r.URL.Path = rest
	if raw := r.URL.RawPath; raw != "" {
		// Keep escapes such as %2F in a node name: the prefix itself is plain ASCII, so it has the same length raw.
		if rawRest := raw[min(len(*bp), len(raw)):]; strings.HasPrefix(raw, *bp) && rawRest != "" {
			r.URL.RawPath = rawRest
		} else {
			r.URL.RawPath = ""
		}
	}
}

// SetReloadHandler registers the callback invoked by POST /reload (used by standalone daemon mode).
func SetReloadHandler(fn func() error) {
	if fn == nil {
		restReloadFn.Store(nil)
		return
	}
	restReloadFn.Store(&fn)
}

// SetStaticUIHandler registers an optional static web UI handler served for non-API paths.
func SetStaticUIHandler(h http.Handler) {
	if h == nil {
		restStaticUI.Store(nil)
		return
	}
	restStaticUI.Store(&h)
}

// SetDeviceNamesHandler registers the LAN address -> device name lookup served at GET /router/devices.
func SetDeviceNamesHandler(fn func() map[string]string) {
	if fn == nil {
		restDeviceNames.Store(nil)
		return
	}
	restDeviceNames.Store(&fn)
}

// SetAvailabilityHandler supplies router health history to authenticated clients.
func SetAvailabilityHandler(fn func() any) {
	restAvailability.Store(&fn)
}

// SetConfigSummaryHandler registers a redacted config summary provider for GET /router/config.
func SetConfigSummaryHandler(fn func() any) {
	if fn == nil {
		restConfigSummary.Store(nil)
		return
	}
	restConfigSummary.Store(&fn)
}

// SetTProxyUDPStatsHandler registers a TPROXY UDP session pool telemetry provider included in GET /metrics.
func SetTProxyUDPStatsHandler(fn func() any) {
	if fn == nil {
		restTProxyUDP.Store(nil)
		return
	}
	restTProxyUDP.Store(&fn)
}

// SetRouterConflictsHandler registers a competing-proxy conflict status provider included in GET /metrics.
func SetRouterConflictsHandler(fn func() any) {
	if fn == nil {
		restConflicts.Store(nil)
		return
	}
	restConflicts.Store(&fn)
}

// startRESTAddr listens on addr (or 127.0.0.1:port when addr is empty). When addr is explicitly set and secret is empty,
// requests without an Authorization header are permitted (for trusted LAN management).
func startRESTAddr(addr string, port int, secret string) error {
	restMu.Lock()
	defer restMu.Unlock()
	if restRunning != nil {
		return errors.New("controller already listening")
	}
	network := "tcp4"
	listenAddr := "127.0.0.1:" + strconv.Itoa(port)
	allowOpen := false
	if addr != "" {
		network = "tcp"
		listenAddr = addr
		allowOpen = secret == ""
	}
	ln, err := net.Listen(network, listenAddr)
	if err != nil {
		return fmt.Errorf("controller %s not reachable: %v", listenAddr, err)
	}
	s := &restServer{
		srv: &http.Server{
			Handler:           newRESTHandlerWithOptions(secret, allowOpen),
			ReadHeaderTimeout: 10 * time.Second,
			IdleTimeout:       60 * time.Second,
			ErrorLog:          log.New(io.Discard, "", 0),
		},
		addr: ln.Addr(),
		done: make(chan struct{}),
	}
	go func() {
		defer close(s.done)
		_ = s.srv.Serve(ln)
	}()
	restRunning = s
	restStartedAt.Store(time.Now().Unix())
	return nil
}

// stopREST closes the listener and every connection and returns when the port is free. A request that is still running (a
// rule-set download) finishes in the background; nothing waits for it. Calling it with no server is fine.
func stopREST() {
	restMu.Lock()
	s := restRunning
	restRunning = nil
	restMu.Unlock()
	if s == nil {
		return
	}
	_ = s.srv.Close()
	<-s.done
}

func newRESTHandler(secret string) http.Handler {
	return newRESTHandlerWithOptions(secret, false)
}

func newRESTHandlerWithOptions(secret string, allowOpen bool) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /version", restVersion)
	mux.HandleFunc("GET /status", restStatus)
	mux.HandleFunc("GET /metrics", restMetrics)
	mux.HandleFunc("GET /router/config", restRouterConfig)
	mux.HandleFunc("GET /router/availability", func(w http.ResponseWriter, r *http.Request) {
		fn := restAvailability.Load()
		if fn == nil || *fn == nil {
			http.NotFound(w, r)
			return
		}
		restJSON(w, http.StatusOK, (*fn)())
	})
	mux.HandleFunc("GET /router/devices", restRouterDevices)
	mux.HandleFunc("PUT /router/mode", restSetRouterMode)
	mux.HandleFunc("GET /proxies", restProxies)
	mux.HandleFunc("GET /proxies/{name}", restProxy)
	mux.HandleFunc("PUT /proxies/{name}", restSelect)
	mux.HandleFunc("GET /proxies/{name}/delay", restDelay)
	mux.HandleFunc("GET /proxies/{name}/line", restLine)
	mux.HandleFunc("GET /proxies/{name}/quality", restQuality)
	mux.HandleFunc("GET /connections", restConnections)
	mux.HandleFunc("DELETE /connections", restCloseAllConnections)
	mux.HandleFunc("DELETE /connections/{id}", restCloseConnection)
	mux.HandleFunc("GET /traffic/summary", restTrafficSummary)
	mux.HandleFunc("GET /traffic/minute", restTrafficMinute)
	mux.HandleFunc("GET /providers/rules", restRuleSets)
	mux.HandleFunc("PUT /providers/rules/{name}", restUpdateRuleSet)
	mux.HandleFunc("POST /preview", restPreview)
	mux.HandleFunc("POST /reload", restReload)
	want := []byte("Bearer " + secret)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		stripRESTBasePath(r)
		if ui := restStaticUI.Load(); ui != nil && (r.URL.Path == "/" || r.URL.Path == "/ui" || len(r.URL.Path) >= 4 && r.URL.Path[:4] == "/ui/") {
			(*ui).ServeHTTP(w, r)
			return
		}
		// A request without the secret learns nothing, not even which paths exist.
		if !allowOpen && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			restError(w, http.StatusUnauthorized, "Unauthorized")
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func restJSON(w http.ResponseWriter, code int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		http.Error(w, "encoding failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}

func restError(w http.ResponseWriter, code int, message string) {
	restJSON(w, code, map[string]string{"message": message})
}

// restAfterLoad, for tests, runs between a request's load of the snapshot and its use: the moment an Apply can publish.
var restAfterLoad func()

// restSnapshot is the published configuration, or an answer to the caller when nothing is published (the core is stopping).
func restSnapshot(w http.ResponseWriter) *snapshot {
	s := cur.Load()
	if restAfterLoad != nil {
		restAfterLoad()
	}
	if s == nil {
		restError(w, http.StatusServiceUnavailable, "core is not running")
	}
	return s
}

func restVersion(w http.ResponseWriter, _ *http.Request) {
	restJSON(w, http.StatusOK, map[string]string{"version": Version})
}

func restStatus(w http.ResponseWriter, _ *http.Request) {
	raw := []byte(Status())
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func restPreview(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Host    string `json:"host"`
		Port    uint16 `json:"port"`
		Network string `json:"network"`
		SrcIP   string `json:"srcIP"`
		Strict  bool   `json:"strict"`
		Direct  bool   `json:"direct"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		restError(w, http.StatusBadRequest, "Body invalid")
		return
	}
	if req.Network == "" {
		req.Network = "tcp"
	}
	if req.Port == 0 {
		req.Port = 443
	}
	var flags Flags
	if req.Strict {
		flags |= FlagStrict
	}
	if req.Direct {
		flags |= FlagDirect
	}
	var srcIP netip.Addr
	if req.SrcIP != "" {
		ip, err := netip.ParseAddr(req.SrcIP)
		if err != nil {
			restError(w, http.StatusBadRequest, "Invalid srcIP")
			return
		}
		srcIP = ip.Unmap()
	}
	res, err := PreviewRouteFrom(srcIP, req.Host, req.Port, req.Network, flags)
	if err != nil {
		restError(w, http.StatusBadRequest, err.Error())
		return
	}
	restJSON(w, http.StatusOK, res)
}

func restReload(w http.ResponseWriter, _ *http.Request) {
	fn := restReloadFn.Load()
	if fn == nil {
		restError(w, http.StatusNotImplemented, "Reload handler not configured")
		return
	}
	if err := (*fn)(); err != nil {
		restError(w, http.StatusBadRequest, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func restSetRouterMode(w http.ResponseWriter, r *http.Request) {
	fn := restRouterMode.Load()
	if fn == nil {
		restError(w, http.StatusNotImplemented, "Router mode not available")
		return
	}
	var req struct {
		Mode string `json:"mode"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<12)).Decode(&req); err != nil {
		restError(w, http.StatusBadRequest, "Body invalid")
		return
	}
	switch req.Mode {
	case "rule", "global", "direct":
	default:
		restError(w, http.StatusBadRequest, "Mode must be rule, global or direct")
		return
	}
	if err := (*fn)(req.Mode); err != nil {
		restError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func restMetrics(w http.ResponseWriter, _ *http.Request) {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	src := connectionSource()
	var activeCount int
	var uploadTotal, downloadTotal int64
	if s, ok := src.(interface{ ConnSummary() (int64, int64, int) }); ok {
		uploadTotal, downloadTotal, activeCount = s.ConnSummary()
	} else {
		rows, totals := src.Connections()
		activeCount = len(rows)
		uploadTotal = totals.Upload
		downloadTotal = totals.Download
	}
	started := restStartedAt.Load()
	var uptime int64
	if started > 0 {
		uptime = time.Now().Unix() - started
	}
	payload := map[string]any{
		"uptimeSec":        uptime,
		"memAlloc":         ms.Alloc,
		"memSys":           ms.Sys,
		"goroutines":       runtime.NumGoroutine(),
		"activeConns":      activeCount,
		"uploadTotal":      uploadTotal,
		"downloadTotal":    downloadTotal,
		"bypassedNodeIPs":  NodeBypassCount(),
		"dns":              RouterDNSStats(),
		"directUDPSockets": DirectUDPSocketStats(),
	}
	if fn := restTProxyUDP.Load(); fn != nil {
		payload["tproxyUDP"] = (*fn)()
	}
	if fn := restConflicts.Load(); fn != nil {
		payload["conflicts"] = (*fn)()
	}
	restJSON(w, http.StatusOK, payload)
}

// restRouterDevices answers {ip: name}; an empty object when no lookup is registered.
func restRouterDevices(w http.ResponseWriter, _ *http.Request) {
	names := map[string]string{}
	if fn := restDeviceNames.Load(); fn != nil {
		names = (*fn)()
	}
	restJSON(w, http.StatusOK, names)
}

func restRouterConfig(w http.ResponseWriter, _ *http.Request) {
	fn := restConfigSummary.Load()
	if fn == nil {
		restError(w, http.StatusNotFound, "Router config summary not available")
		return
	}
	restJSON(w, http.StatusOK, (*fn)())
}

func restCloseAllConnections(w http.ResponseWriter, _ *http.Request) {
	theConns.CloseAll()
	w.WriteHeader(http.StatusNoContent)
}

func restCloseConnection(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		restError(w, http.StatusBadRequest, "Missing connection id")
		return
	}
	theConns.CloseWhere(func(c *ConnInfo) bool { return c.ID == id })
	w.WriteHeader(http.StatusNoContent)
}

// --- proxies ---

// restEntry is one /proxies entry. A group has now and all (the app tells groups by all); a node has neither.
type restEntry struct {
	Name        string       `json:"name"`
	Type        string       `json:"type"`
	Now         *string      `json:"now,omitempty"`
	All         *[]string    `json:"all,omitempty"`
	History     []restSample `json:"history"`
	Unsupported []string     `json:"unsupported,omitempty"`
	Hidden      bool         `json:"hidden,omitempty"`
	UDP         bool         `json:"udp"`
}

type restSample struct {
	Time  time.Time `json:"time"`
	Delay uint16    `json:"delay"`
}

func newRESTEntry(in V2X.Info) restEntry {
	e := restEntry{Name: in.Name, Type: in.Type, Hidden: in.Hidden, UDP: in.UDP, History: make([]restSample, len(in.History)), Unsupported: in.Unsupported}
	for i, h := range in.History {
		e.History[i] = restSample{Time: h.Time, Delay: h.Delay}
	}
	if in.All != nil {
		e.Now, e.All = &in.Now, &in.All
	}
	return e
}

func restProxies(w http.ResponseWriter, _ *http.Request) {
	s := restSnapshot(w)
	if s == nil {
		return
	}
	out := make(map[string]restEntry, len(s.exits))
	for name, x := range s.exits {
		if rep, ok := capability[V2X.Reporter](s, x); ok {
			out[name] = newRESTEntry(rep.Info())
		}
	}
	if s.order != nil {
		out["GLOBAL"] = newRESTEntry(V2X.Info{Name: "GLOBAL", Type: "selector", Now: "DIRECT", All: append([]string{}, s.order...), UDP: true})
	}
	restJSON(w, http.StatusOK, map[string]any{"proxies": out})
}

// restExitNamed is the exit a request names, or false after answering 404.
func restExitNamed(w http.ResponseWriter, r *http.Request) (*snapshot, V2X.Exit, bool) {
	s := restSnapshot(w)
	if s == nil {
		return nil, nil, false
	}
	x, ok := s.exits[r.PathValue("name")]
	if !ok {
		restError(w, http.StatusNotFound, "Resource not found")
	}
	return s, x, ok
}

func restProxy(w http.ResponseWriter, r *http.Request) {
	if r.PathValue("name") == "GLOBAL" {
		if s := restSnapshot(w); s != nil {
			restJSON(w, http.StatusOK, newRESTEntry(V2X.Info{Name: "GLOBAL", Type: "selector", Now: "DIRECT", All: append([]string{}, s.order...), UDP: true}))
		}
		return
	}
	s, x, ok := restExitNamed(w, r)
	if !ok {
		return
	}
	rep, ok := capability[V2X.Reporter](s, x)
	if !ok {
		restError(w, http.StatusNotFound, "Resource not found")
		return
	}
	restJSON(w, http.StatusOK, newRESTEntry(rep.Info()))
}

// restSelect picks a member of a group (a select group, or a url-test / fallback group, which then keeps the pick until it is
// released) and remembers it for the next start.
func restSelect(w http.ResponseWriter, r *http.Request) {
	selectionTxn.Lock()
	defer selectionTxn.Unlock()
	s, x, ok := restExitNamed(w, r)
	if !ok {
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		restError(w, http.StatusBadRequest, "Body invalid")
		return
	}
	ch, ok := capability[V2X.Chooser](s, x)
	if !ok || x.Kind() != V2X.KindGroup {
		restError(w, http.StatusBadRequest, "Must be a group")
		return
	}
	if !chooserHas(ch, req.Name) {
		restError(w, http.StatusBadRequest, "Selector update error: proxy not exist")
		return
	}
	values := copyMap(selections.values)
	values[x.Name()] = req.Name
	// Membership was checked above and cannot change while selectionTxn is held.
	// Set preserves fallback's immediate probe of a manually selected dead node.
	if err := selections.commit(values, func() { _ = ch.Set(req.Name) }); err != nil {
		restError(w, http.StatusInternalServerError, "Selection could not be saved")
		return
	}
	// Complete this manual transition before acknowledging it, so a following
	// switch cannot coalesce away connections opened through the intermediate pick.
	evaluateChoices(false)
	w.WriteHeader(http.StatusNoContent)
}

// restDelay measures one node now. A test that ran out of time answers 504 (the app also reads 408 as a timeout); a node that
// answered wrongly or not at all gives 503.
func restDelay(w http.ResponseWriter, r *http.Request) {
	s, x, ok := restExitNamed(w, r)
	if !ok {
		return
	}
	probe, ok := capability[V2X.Checked](s, x)
	if !ok {
		restError(w, http.StatusBadRequest, "Cannot be tested")
		return
	}
	q := r.URL.Query()
	timeout, err := strconv.Atoi(q.Get("timeout"))
	if err != nil || timeout <= 0 {
		restError(w, http.StatusBadRequest, "Body invalid")
		return
	}
	url := q.Get("url")
	if url == "" {
		url = probeURL
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Millisecond)
	defer cancel()
	delay, err := probe.Probe(ctx, url, q.Get("expected"), currentCheckGeneration())
	if ctx.Err() != nil {
		restError(w, http.StatusGatewayTimeout, "Timeout")
		return
	}
	if err != nil || delay == 0 {
		restError(w, http.StatusServiceUnavailable, "An error occurred in the delay test")
		return
	}
	restJSON(w, http.StatusOK, map[string]uint16{"delay": delay})
}

// --- connections ---

type restConn struct {
	ID          string       `json:"id"`
	Metadata    restConnMeta `json:"metadata"`
	Upload      int64        `json:"upload"`
	Download    int64        `json:"download"`
	Start       time.Time    `json:"start"`
	Chains      []string     `json:"chains"` // innermost first, as the app reads them
	Rule        string       `json:"rule"`
	RulePayload string       `json:"rulePayload"`
}

// restConnMeta writes the ports as strings, as the app has always been sent them.
type restConnMeta struct {
	Network         string `json:"network"`
	SourcePort      string `json:"sourcePort"`
	DestinationIP   string `json:"destinationIP"`
	DestinationPort string `json:"destinationPort"`
	Host            string `json:"host"`
}

func restConnections(w http.ResponseWriter, _ *http.Request) {
	rows, totals := connectionSource().Connections()
	out := make([]restConn, len(rows))
	for i := range rows {
		c := &rows[i]
		chains := make([]string, len(c.Chain))
		for j, name := range c.Chain {
			chains[len(chains)-1-j] = name
		}
		m := restConnMeta{
			Network: c.Network, SourcePort: strconv.Itoa(int(c.SrcPort)), DestinationPort: strconv.Itoa(int(c.DstPort)), Host: c.Host,
		}
		if c.DstIP.IsValid() {
			m.DestinationIP = c.DstIP.String()
		}
		out[i] = restConn{
			ID: c.ID, Metadata: m, Upload: c.Upload, Download: c.Download, Start: c.Start, Chains: chains,
			Rule: c.Rule, RulePayload: c.RulePayload,
		}
	}
	restJSON(w, http.StatusOK, map[string]any{"connections": out, "uploadTotal": totals.Upload, "downloadTotal": totals.Download})
}

type restTrafficSummaryPayload struct {
	UploadTotal   int64 `json:"uploadTotal"`
	DownloadTotal int64 `json:"downloadTotal"`
	Count         int   `json:"count"`
}

func restTrafficSummary(w http.ResponseWriter, _ *http.Request) {
	src := connectionSource()
	if s, ok := src.(interface{ ConnSummary() (int64, int64, int) }); ok {
		up, down, count := s.ConnSummary()
		restJSON(w, http.StatusOK, restTrafficSummaryPayload{UploadTotal: up, DownloadTotal: down, Count: count})
		return
	}
	rows, totals := src.Connections()
	restJSON(w, http.StatusOK, restTrafficSummaryPayload{UploadTotal: totals.Upload, DownloadTotal: totals.Download, Count: len(rows)})
}

// restMinute is the sealed minute of /traffic/minute (OV3). Chains are as the core reports them, outermost first, the exit
// last (the opposite of /connections' chains); identity is as the extension sent it. Times are Unix milliseconds.
type restMinute struct {
	From    int64       `json:"from"`
	To      int64       `json:"to"`
	Partial bool        `json:"partial"`
	Rows    []MinuteRow `json:"rows"`
}

func restTrafficMinute(w http.ResponseWriter, _ *http.Request) {
	m := minuteSource()
	if m == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	restJSON(w, http.StatusOK, restMinute{From: m.From.UnixMilli(), To: m.To.UnixMilli(), Partial: m.Partial, Rows: m.Rows})
}

// --- rule sets ---

type restRuleSet struct {
	Name        string    `json:"name"`
	Type        string    `json:"type"`
	Behavior    string    `json:"behavior"`
	VehicleType string    `json:"vehicleType"`
	RuleCount   int       `json:"ruleCount"`
	Skipped     int       `json:"skipped,omitempty"`
	UpdatedAt   time.Time `json:"updatedAt"` // the zero time when the set was never loaded from a download
}

func restRuleSets(w http.ResponseWriter, _ *http.Request) {
	s := restSnapshot(w)
	if s == nil {
		return
	}
	out := make(map[string]restRuleSet, len(s.sets))
	for name, p := range s.sets {
		rs := restRuleSet{
			Name: name, Type: "Rule", Behavior: ruleBehaviorName(p.def.Behavior), VehicleType: "HTTP", RuleCount: p.Count(), Skipped: p.Skipped(),
		}
		if u, ok := any(p).(interface{ UpdatedAt() time.Time }); ok {
			rs.UpdatedAt = u.UpdatedAt()
		}
		out[name] = rs
	}
	restJSON(w, http.StatusOK, map[string]any{"providers": out})
}

// restUpdateRuleSet downloads the set again and answers when that is over. The error is the set's own redacted one, never an
// address.
func restUpdateRuleSet(w http.ResponseWriter, r *http.Request) {
	s := restSnapshot(w)
	if s == nil {
		return
	}
	p, ok := s.sets[r.PathValue("name")]
	if !ok {
		restError(w, http.StatusNotFound, "Resource not found")
		return
	}
	if err := p.Update(); err != nil {
		restError(w, http.StatusServiceUnavailable, err.Error())
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
