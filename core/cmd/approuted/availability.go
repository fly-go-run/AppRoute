package main

import (
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type hourStats struct {
	Total  int `json:"total"`
	Failed int `json:"failed"`
	Slow   int `json:"slow"`
}
type dayStats map[string][24]hourStats
type availability struct {
	mu     sync.Mutex
	days   map[string]dayStats
	path   string
	probes []healthProbe
}
type healthProbe struct {
	name  string
	slow  time.Duration
	check func() error
}

func localListener(addr string) string {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return addr
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return net.JoinHostPort(host, port)
}

func newAvailability(home, dns, socks string) *availability {
	a := &availability{path: filepath.Join(home, "availability.json")}
	if raw, err := os.ReadFile(a.path); err == nil {
		if json.Unmarshal(raw, &a.days) != nil {
			a.days = nil
			log.Print("invalid availability history")
		}
	}
	if a.days == nil {
		a.days = make(map[string]dayStats)
	}
	a.probes = []healthProbe{{"本机 DNS", 500 * time.Millisecond, func() error { return probeDNSAddress(localListener(dns)) }}}
	if socks != "" {
		proxy := &url.URL{Scheme: "socks5", Host: localListener(socks)}
		client := &http.Client{Timeout: 8 * time.Second, Transport: &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		a.probes = append(a.probes, healthProbe{"外网 · Gstatic", 2 * time.Second, func() error {
			resp, err := client.Get("https://www.gstatic.com/generate_204")
			if err != nil {
				return err
			}
			defer resp.Body.Close()
			if resp.StatusCode != 204 {
				return fmt.Errorf("HTTP %d", resp.StatusCode)
			}
			return nil
		}})
	}
	return a
}

var chinaTime = time.FixedZone("UTC+8", 8*3600)

func (a *availability) record(t time.Time, name string, failed, slow bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	t = t.In(chinaTime)
	date := t.Format(time.DateOnly)
	for d := range a.days {
		if d < t.AddDate(0, 0, -6).Format(time.DateOnly) || d > date {
			delete(a.days, d)
		}
	}
	if a.days[date] == nil {
		a.days[date] = dayStats{}
	}
	hours := a.days[date][name]
	h := &hours[t.Hour()]
	h.Total++
	if failed {
		h.Failed++
	} else if slow {
		h.Slow++
	}
	a.days[date][name] = hours
}

func (a *availability) snapshot() any {
	a.mu.Lock()
	defer a.mu.Unlock()
	dates := make([]string, 7)
	now := time.Now().In(chinaTime)
	for i := range dates {
		dates[i] = now.AddDate(0, 0, -i).Format(time.DateOnly)
	}
	days := make(map[string]dayStats)
	for d, rows := range a.days {
		days[d] = dayStats{}
		for name, row := range rows {
			days[d][name] = row
		}
	}
	return map[string]any{"dates": dates, "days": days}
}

func (a *availability) save() error {
	a.mu.Lock()
	data, err := json.Marshal(a.days)
	a.mu.Unlock()
	if err != nil {
		return err
	}
	if err = os.WriteFile(a.path+".tmp", data, 0600); err != nil {
		return err
	}
	return os.Rename(a.path+".tmp", a.path)
}

func (a *availability) run() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for n := 0; ; n++ {
		for _, p := range a.probes {
			start := time.Now()
			err := p.check()
			a.record(start, p.name, err != nil, time.Since(start) >= p.slow)
		}
		// Limit writes on flash-backed home directories.
		if n%15 == 0 {
			if err := a.save(); err != nil {
				log.Printf("save availability: %v", err)
			}
		}
		<-ticker.C
	}
}
