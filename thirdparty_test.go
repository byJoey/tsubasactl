package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func sampleTarget() clientTarget {
	return clientTarget{
		NodeName:  "la10",
		ProxyTag:  "la10-Tsubasa",
		SrvHost:   "23.238.13.36",
		SrvCIDRs:  []string{"23.238.13.36/32"},
		SocksHost: "127.0.0.1",
		SocksPort: 1080,
	}
}

func TestSingboxNewAndPatchIdempotent(t *testing.T) {
	ct := sampleTarget()
	dir := t.TempDir()
	genPath, err := setupSingboxNew(ct, filepath.Join(dir, "sb-new.json"))
	if err != nil {
		t.Fatalf("setupSingboxNew: %v", err)
	}
	raw, err := os.ReadFile(genPath)
	if err != nil {
		t.Fatalf("read generated: %v", err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatalf("invalid json: %v", err)
	}

	// Patch an existing sing-box config twice and verify idempotency
	existing := `{
  "inbounds": [
    {"type": "tun", "tag": "tun-in", "stack": "gvisor", "route_exclude_address": ["192.168.0.0/16"]}
  ],
  "outbounds": [
    {"type": "selector", "tag": "proxy", "outbounds": ["old-node", "direct"]},
    {"type": "direct", "tag": "direct"}
  ],
  "route": {
    "rules": [
      {"action": "sniff"},
      {"geosite": ["cn"], "outbound": "direct"}
    ]
  }
}`
	existPath := filepath.Join(dir, "exist.json")
	if err := os.WriteFile(existPath, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}
	bak1, _, err := setupSingboxPatch(ct, existPath)
	if err != nil || bak1 == "" {
		t.Fatalf("patch 1 failed: %v", err)
	}
	b1, _ := os.ReadFile(existPath)
	if _, _, err := setupSingboxPatch(ct, existPath); err != nil {
		t.Fatalf("patch 2 failed: %v", err)
	}
	b2, _ := os.ReadFile(existPath)
	if string(b1) != string(b2) {
		t.Fatalf("sing-box patch not idempotent:\n---1---\n%s\n---2---\n%s", b1, b2)
	}
	if !strings.Contains(string(b2), `"stack": "system"`) || !strings.Contains(string(b2), `"23.238.13.36/32"`) {
		t.Fatalf("missing tun fixes in patched sing-box:\n%s", b2)
	}
}

func TestClashNewAndPatchIdempotent(t *testing.T) {
	ct := sampleTarget()
	dir := t.TempDir()
	genPath, err := setupClashNew(ct, filepath.Join(dir, "clash-new.yaml"))
	if err != nil {
		t.Fatalf("setupClashNew: %v", err)
	}
	gb, _ := os.ReadFile(genPath)
	if !strings.Contains(string(gb), "IP-CIDR,23.238.13.36/32,DIRECT,no-resolve") || !strings.Contains(string(gb), "stack: system") {
		t.Fatalf("generated clash yaml missing key fields:\n%s", gb)
	}

	existing := `mixed-port: 7890
tun:
  enable: true
  stack: gvisor
  auto-route: true

proxies:
  - {name: old-hk, type: ss, server: 1.1.1.1, port: 443}

proxy-groups:
  - name: PROXY
    type: select
    proxies:
      - old-hk
      - DIRECT

rules:
  - GEOIP,CN,DIRECT
  - MATCH,PROXY
`
	existPath := filepath.Join(dir, "profile.yaml")
	if err := os.WriteFile(existPath, []byte(existing), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := setupClashPatch(ct, existPath); err != nil {
		t.Fatalf("clash patch 1: %v", err)
	}
	b1, _ := os.ReadFile(existPath)
	if _, _, err := setupClashPatch(ct, existPath); err != nil {
		t.Fatalf("clash patch 2: %v", err)
	}
	b2, _ := os.ReadFile(existPath)
	if string(b1) != string(b2) {
		t.Fatalf("clash patch not idempotent:\n---1---\n%s\n---2---\n%s", b1, b2)
	}
	if !strings.Contains(string(b2), "stack: system") || !strings.Contains(string(b2), "23.238.13.36/32") || !strings.Contains(string(b2), `"la10-Tsubasa"`) {
		t.Fatalf("patched clash yaml missing entries:\n%s", b2)
	}
}

func TestV2rayNNewAndPatch(t *testing.T) {
	ct := sampleTarget()
	dir := t.TempDir()
	outDir, link, err := setupV2rayNNew(ct, filepath.Join(dir, "v2n-out"))
	if err != nil {
		t.Fatalf("setupV2rayNNew: %v", err)
	}
	if !strings.HasPrefix(link, "socks://127.0.0.1:1080#") {
		t.Fatalf("unexpected socks link: %s", link)
	}
	for _, fn := range []string{"socks-link.txt", "routing-rules.json", "custom-singbox.json", "README.txt"} {
		if _, err := os.Stat(filepath.Join(outDir, fn)); err != nil {
			t.Fatalf("missing exported file %s: %v", fn, err)
		}
	}

	// Patch guiNConfig.json twice
	guiCfg := `{"TunModeItem":{"AutoRoute":true,"EnableTun":true,"RouteExcludeAddress":["198.18.0.0/15"],"Stack":"gvisor"}}`
	cfgPath := filepath.Join(dir, "guiNConfig.json")
	if err := os.WriteFile(cfgPath, []byte(guiCfg), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := setupV2rayNPatch(ct, cfgPath); err != nil {
		t.Fatalf("v2rayn patch 1: %v", err)
	}
	b1, _ := os.ReadFile(cfgPath)
	if _, _, err := setupV2rayNPatch(ct, cfgPath); err != nil {
		t.Fatalf("v2rayn patch 2: %v", err)
	}
	b2, _ := os.ReadFile(cfgPath)
	if string(b1) != string(b2) {
		t.Fatalf("v2rayn guiNConfig patch not idempotent")
	}
	if !strings.Contains(string(b2), `"Stack": "system"`) || !strings.Contains(string(b2), `"23.238.13.36/32"`) {
		t.Fatalf("patched guiNConfig missing tun fix:\n%s", b2)
	}

	// Patch exported rules array JSON
	rulesPath := filepath.Join(dir, "rules.json")
	if err := os.WriteFile(rulesPath, []byte(`[{"Id":"r1","OutboundTag":"direct","Ip":["geoip:cn"]}]`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := setupV2rayNPatch(ct, rulesPath); err != nil {
		t.Fatalf("v2rayn rules patch: %v", err)
	}
	rb, _ := os.ReadFile(rulesPath)
	if !strings.Contains(string(rb), "23.238.13.36/32") {
		t.Fatalf("patched rules missing anti-loop:\n%s", rb)
	}
}
