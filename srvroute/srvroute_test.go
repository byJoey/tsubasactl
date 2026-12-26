package srvroute

import (
	"strings"
	"testing"
)

func TestParseOutboundsAndRules(t *testing.T) {
	samples := []string{
		"socks5://user:pass@1.2.3.4:1080#my-socks",
		"http://u:p@5.6.7.8:8080#my-http",
		"vless://11111111-1111-1111-1111-111111111111@example.com:443?security=reality&sni=www.bing.com&pbk=abc123&sid=0102&fp=chrome#rel",
		"hysteria2://secret@example.com:8443?sni=example.com#hy2-node",
		"1.2.3.4:1080:alice:bob",
	}
	for _, s := range samples {
		outs, errs := parseOutbounds(s)
		if len(errs) != 0 || len(outs) != 1 {
			t.Fatalf("parseOutbounds(%q) got outs=%d errs=%v", s, len(outs), errs)
		}
	}

	its, warns, err := parseItems("geostie:openai, claude.ai, 1.2.3.0/24, tiktok")
	if err != nil {
		t.Fatalf("parseItems err: %v", err)
	}
	if len(warns) == 0 || !strings.Contains(warns[0], "geosite") {
		t.Fatalf("expected geostie typo warning, got %v", warns)
	}
	if len(its) != 4 {
		t.Fatalf("expected 4 items, got %d", len(its))
	}
}

func TestSBConfigGeneration(t *testing.T) {
	st := &State{
		Enabled:   true,
		RedirPort: 17892,
		TestPort:  17894,
		TestPass:  "testpass",
		Outbounds: []*Outbound{
			{
				Name:   "warp",
				Kind:   "WARP 免费版",
				Server: "162.159.192.1:2408",
				Endpoint: true,
				Config: map[string]any{
					"type": "wireguard",
				},
			},
		},
		Rules: []*Rule{
			{Label: "AI", Items: []string{"geosite:openai", "claude.ai"}, Out: "warp"},
		},
		Final: "direct",
	}
	cfg := sbConfig(st)
	inbs, _ := cfg["inbounds"].([]any)
	if len(inbs) < 2 {
		t.Fatalf("expected redirect + test mixed inbounds, got %d", len(inbs))
	}
	route, _ := cfg["route"].(map[string]any)
	if route["final"] != "direct" {
		t.Fatalf("expected final direct, got %v", route["final"])
	}
	sets, _ := route["rule_set"].([]any)
	if len(sets) != 1 {
		t.Fatalf("expected 1 rule_set (geosite-openai), got %d", len(sets))
	}
}
