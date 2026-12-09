package main

import (
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/fly-go-run/AppRoute/core/engine"
	"github.com/fly-go-run/AppRoute/core/internal/corelog"
	"github.com/fly-go-run/AppRoute/core/router"
	"github.com/fly-go-run/AppRoute/core/router/ui"
)

func main() {
	configPath := flag.String("config", "/etc/approuted/config.yaml", "path to approuted YAML config")
	checkOnly := flag.Bool("check", false, "validate config and exit")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Println(engine.Version)
		return
	}

	logger := log.New(os.Stdout, "[approuted] ", log.LstdFlags)

	loaded, err := loadConfig(*configPath)
	if err != nil {
		logger.Fatalf("load config: %v", err)
	}
	if *checkOnly {
		if _, err := engine.ParseProfile(loaded.engineOpts.Profile); err != nil {
			logger.Fatalf("profile invalid: %v", err)
		}
		fmt.Printf("config ok: %s (nodes=%d, devices=%d, dns=%s, redir=%d, tproxy=%d, socks=%s, controller=%s)\n",
			*configPath, len(loaded.cfg.Nodes), len(loaded.cfg.Devices),
			loaded.cfg.DNS.Listen, loaded.cfg.Inbound.RedirPort, loaded.cfg.Inbound.TProxyPort, loaded.cfg.Inbound.SocksListen, loaded.cfg.Controller.Listen)
		return
	}

	if err := os.MkdirAll(loaded.cfg.HomeDir, 0o700); err != nil {
		logger.Fatalf("mkdir home_dir: %v", err)
	}
	if unreported, err := engine.SetupCrashLog(filepath.Join(loaded.cfg.HomeDir, "crash.log")); err == nil && !unreported.IsZero() {
		logger.Printf("previous crash recorded at %s", unreported.Format("2006-01-02 15:04:05"))
	}

	applyLogLevel(loaded.cfg.LogLevel)
	if loaded.cfg.Controller.Secret == "" && !isLoopbackListen(loaded.cfg.Controller.Listen) {
		logger.Printf("WARNING: controller is listening on non-loopback %s without controller.secret; configure controller.secret to protect API access", loaded.cfg.Controller.Listen)
	}
	engine.SetOutboundMark(loaded.cfg.Inbound.FWMark)
	if loaded.cfg.DNS.Mode == "fake-ip" {
		if err := engine.SetEnhancedMode(engine.EnhancedOn, loaded.cfg.DNS.FakeIPRange); err != nil {
			logger.Fatalf("set fake-ip mode: %v", err)
		}
	}

	engine.SetStaticUIHandler(ui.Handler())
	engine.SetRESTBasePath(loaded.cfg.Controller.BasePath)
	var currentMu sync.RWMutex
	currentLoaded := loaded
	engine.SetConfigSummaryHandler(func() any {
		currentMu.RLock()
		defer currentMu.RUnlock()
		return currentLoaded.redactedSummary()
	})
	engine.SetDeviceNamesHandler(func() map[string]string {
		currentMu.RLock()
		cfg := currentLoaded.cfg
		currentMu.RUnlock()
		return router.DeviceNames(cfg.DHCPLeases, cfg.Devices)
	})

	engine.SetStrictDestinationMatcher(loaded.devices.IsStrictDestination)

	info, err := engine.Start(loaded.engineOpts)
	if err != nil {
		logger.Fatalf("start engine: %v", err)
	}
	logger.Printf("engine started: nodes=%d skipped=%d fwmark=0x%x",
		info.Nodes, info.Skipped, loaded.cfg.Inbound.FWMark)

	dnsSrv := router.NewDNSServer(loaded.cfg.DNS.Listen, loaded.dnsOpts, loaded.devices, logger)
	if err := dnsSrv.Start(); err != nil {
		engine.Stop()
		logger.Fatalf("start dns: %v", err)
	}
	if loaded.cfg.DNS.Listen != "" {
		logger.Printf("dns listening on %s (mode=%s, block_https_svcb=%v, filter_aaaa=%v)",
			loaded.cfg.DNS.Listen, loaded.cfg.DNS.Mode, loaded.dnsOpts.BlockHTTPSSVCB, loaded.dnsOpts.FilterAAAA)
	}

	socksSrv := router.NewSOCKS5Server(loaded.cfg.Inbound.SocksListen, loaded.devices, logger)
	if err := socksSrv.Start(); err != nil {
		_ = dnsSrv.Close()
		engine.Stop()
		logger.Fatalf("start socks5: %v", err)
	}
	if loaded.cfg.Inbound.SocksListen != "" {
		logger.Printf("socks5 listening on %s", loaded.cfg.Inbound.SocksListen)
	}

	redirSrv := router.NewRedirectServer(loaded.cfg.Inbound.RedirPort, loaded.devices, logger)
	if err := redirSrv.Start(); err != nil {
		_ = socksSrv.Close()
		_ = dnsSrv.Close()
		engine.Stop()
		logger.Fatalf("start tcp redirect: %v", err)
	}
	if loaded.cfg.Inbound.RedirPort > 0 {
		logger.Printf("tcp redirect listening on :%d", loaded.cfg.Inbound.RedirPort)
	}

	tproxySrv := router.NewTProxyServer(
		loaded.cfg.Inbound.TProxyPort,
		loaded.cfg.Inbound.IPv6,
		loaded.cfg.Inbound.FWMark,
		loaded.devices,
		logger,
	)
	if err := tproxySrv.Start(); err != nil {
		_ = redirSrv.Close()
		_ = socksSrv.Close()
		_ = dnsSrv.Close()
		engine.Stop()
		logger.Fatalf("start tproxy: %v", err)
	}
	if loaded.cfg.Inbound.TProxyPort > 0 {
		logger.Printf("tproxy listening on :%d (ipv6=%v)", loaded.cfg.Inbound.TProxyPort, loaded.cfg.Inbound.IPv6)
	}

	nodeBypass := router.NewNodeBypassManager("inet approuted", "node_bypass_v4", 5*time.Minute, logger)
	nodeBypass.Start()

	var reloadMu sync.Mutex
	reload := func() error {
		reloadMu.Lock()
		defer reloadMu.Unlock()
		next, err := loadConfig(*configPath)
		if err != nil {
			return err
		}
		res, err := engine.ApplyWithSecrets(next.engineOpts.ShareLinks, next.engineOpts.Rules, next.engineOpts.Profile, next.engineOpts.SecretURLs)
		if err != nil {
			return err
		}
		currentMu.RLock()
		prev := currentLoaded
		currentMu.RUnlock()
		effective, restartFields := mergeReloadConfig(prev, next)

		applyLogLevel(effective.cfg.LogLevel)
		dnsSrv.SetOptions(effective.dnsOpts)
		dnsSrv.SetDevices(effective.devices)
		socksSrv.SetDevices(effective.devices)
		redirSrv.SetDevices(effective.devices)
		tproxySrv.SetDevices(effective.devices)
		engine.SetStrictDestinationMatcher(effective.devices.IsStrictDestination)
		nodeBypass.Trigger()

		currentMu.Lock()
		currentLoaded = effective
		currentMu.Unlock()
		if len(restartFields) > 0 {
			logger.Printf("reloaded config atomically (rulesets=%d, subs=%d, missingTargets=%d; restart required for: %s)",
				len(res.RuleSets), len(res.Subscriptions), len(res.MissingTargets), strings.Join(restartFields, ", "))
		} else {
			logger.Printf("reloaded config atomically (rulesets=%d, subs=%d, missingTargets=%d)",
				len(res.RuleSets), len(res.Subscriptions), len(res.MissingTargets))
		}
		return nil
	}
	engine.SetReloadHandler(reload)

	// Open the REST controller ONLY after every data-plane inbound and initial node-bypass snapshot is active,
	// so init readiness probes (/version) never activate nftables/dnsmasq before traffic can be served.
	if err := engine.StartController(); err != nil {
		engine.SetReloadHandler(nil)
		engine.SetStrictDestinationMatcher(nil)
		nodeBypass.Close()
		_ = tproxySrv.Close()
		_ = redirSrv.Close()
		_ = socksSrv.Close()
		_ = dnsSrv.Close()
		engine.Stop()
		logger.Fatalf("start controller: %v", err)
	}
	logger.Printf("controller listening on %s", loaded.cfg.Controller.Listen)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
	for sig := range sigCh {
		if sig == syscall.SIGHUP {
			if err := reload(); err != nil {
				logger.Printf("reload failed (kept running config): %v", err)
			}
			continue
		}
		logger.Printf("received %s, shutting down...", sig)
		break
	}

	engine.SetReloadHandler(nil)
	engine.SetStrictDestinationMatcher(nil)
	nodeBypass.Close()
	_ = tproxySrv.Close()
	_ = redirSrv.Close()
	_ = socksSrv.Close()
	_ = dnsSrv.Close()
	engine.Stop()
	logger.Printf("stopped cleanly")
}

func applyLogLevel(level string) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "debug":
		corelog.SetLevel(corelog.DEBUG)
	case "info":
		corelog.SetLevel(corelog.INFO)
	default:
		corelog.SetLevel(corelog.WARNING)
	}
}

func isLoopbackListen(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}
