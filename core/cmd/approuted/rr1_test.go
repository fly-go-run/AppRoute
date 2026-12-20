package main

import (
	"encoding/json"
	"os"
	"testing"
)

// Both implementations compare with the same offline inputs and expected routing order.
func TestRR1Config(t *testing.T) {
	cfg, err := loadConfig("testdata/rr1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg.cfg.OutboundMode = modeRule
	cfg, err = buildLoadedConfig(cfg.cfg)
	if err != nil {
		t.Fatal(err)
	}
	var profile map[string]any
	if err := json.Unmarshal([]byte(cfg.engineOpts.Profile), &profile); err != nil {
		t.Fatal(err)
	}
	for key, value := range profile {
		if value == nil {
			delete(profile, key)
		}
	}
	got, err := json.MarshalIndent(map[string]any{"profile": profile, "rules": cfg.engineOpts.Rules}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if os.Getenv("RR1_UPDATE_FIXTURE") == "1" {
		if err := os.WriteFile("testdata/rr1.json", append(got, '\n'), 0644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile("testdata/rr1.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(got)+"\n" != string(want) {
		t.Fatalf("RR1 config mismatch: %s", got)
	}
}
