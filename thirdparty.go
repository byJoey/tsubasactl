package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ── 第三方客户端（sing-box / Clash / v2rayN）一键配置 ──────
// 支持两条路径：
//   1. new   零配置生成完整可用配置（自动带防回环、TUN 排除地址与 system 栈、国内直连）
//   2. patch 自动备份并幂等修改已有配置（保留原配置，不产生重复条目）

type clientTarget struct {
	NodeName  string
	ProxyTag  string
	SrvHost   string
	SrvDomain string
	SrvCIDRs  []string
	SocksHost string
	SocksPort int
}

func buildClientTarget(st *State) (clientTarget, error) {
	n, _ := st.activeNode()
	if n == nil {
		return clientTarget{}, errors.New("还没有任何节点，请先执行 tsb add 添加一个 tsubasa:// 节点")
	}
	sh, spStr, err := net.SplitHostPort(st.Settings.ListenAddr)
	if err != nil {
		sh, spStr = "127.0.0.1", "1080"
	}
	if sh == "" || sh == "0.0.0.0" || sh == "::" {
		sh = "127.0.0.1"
	}
	sp, err := strconv.Atoi(spStr)
	if err != nil || sp <= 0 {
		sp = 1080
	}

	host := strings.Trim(n.Host(), "[]")
	ct := clientTarget{
		NodeName:  n.Name,
		ProxyTag:  sanitizeExitName(n.Name) + "-Tsubasa",
		SrvHost:   host,
		SocksHost: sh,
		SocksPort: sp,
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.To4() != nil {
			ct.SrvCIDRs = []string{ip.To4().String() + "/32"}
		} else {
			ct.SrvCIDRs = []string{ip.String() + "/128"}
		}
	} else {
		ct.SrvDomain = host
		if ips, err := net.LookupIP(host); err == nil {
			seen := map[string]bool{}
			for _, ip := range ips {
				var cidr string
				if v4 := ip.To4(); v4 != nil {
					cidr = v4.String() + "/32"
				} else {
					cidr = ip.String() + "/128"
				}
				if !seen[cidr] {
					seen[cidr] = true
					ct.SrvCIDRs = append(ct.SrvCIDRs, cidr)
				}
			}
		}
	}
	return ct, nil
}

func exportDir() string {
	return filepath.Join(dataDir(), "export")
}

func backupFile(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	bak := fmt.Sprintf("%s.bak-%s", path, time.Now().Format("20060102-150405"))
	if err := os.WriteFile(bak, b, 0600); err != nil {
		return "", err
	}
	return bak, nil
}

func expandHome(p string) string {
	p = strings.TrimSpace(strings.Trim(p, "\"'"))
	if strings.HasPrefix(p, "~/") {
		if h, err := os.UserHomeDir(); err == nil {
			return filepath.Join(h, p[2:])
		}
	}
	return p
}

// ── 1. sing-box ──────────────────────────────────────────

func generateSingboxConfig(ct clientTarget) map[string]any {
	tunIn := map[string]any{
		"type":         "tun",
		"tag":          "tun-in",
		"address":      []string{"172.19.0.1/30"},
		"auto_route":   true,
		"strict_route": true,
		"stack":        "system",
	}
	if len(ct.SrvCIDRs) > 0 {
		tunIn["route_exclude_address"] = ct.SrvCIDRs
	}

	rules := []any{
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "dns", "action": "hijack-dns"},
	}
	antiLoop := map[string]any{"outbound": "direct"}
	if len(ct.SrvCIDRs) > 0 {
		antiLoop["ip_cidr"] = ct.SrvCIDRs
	}
	if ct.SrvDomain != "" {
		antiLoop["domain"] = []string{ct.SrvDomain}
	}
	if len(antiLoop) > 1 {
		rules = append(rules, antiLoop)
	}
	rules = append(rules,
		map[string]any{"ip_is_private": true, "outbound": "direct"},
		map[string]any{"rule_set": []string{"geosite-ads"}, "action": "reject"},
		map[string]any{"rule_set": []string{"geosite-ai"}, "outbound": "AI 服务"},
		map[string]any{"rule_set": []string{"geosite-youtube", "geosite-google"}, "outbound": "Google / YouTube"},
		map[string]any{"rule_set": []string{"geosite-telegram", "geoip-telegram"}, "outbound": "Telegram"},
		map[string]any{"rule_set": []string{"geosite-github"}, "outbound": "GitHub"},
		map[string]any{"rule_set": []string{"geosite-cn", "geoip-cn"}, "outbound": "国内直连"},
	)

	srs := func(tag, kind, name string) map[string]any {
		return map[string]any{
			"tag":             tag,
			"type":            "remote",
			"format":          "binary",
			"url":             fmt.Sprintf("https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/sing/geo/%s/%s.srs", kind, name),
			"download_detour": "节点选择",
		}
	}

	return map[string]any{
		"log": map[string]any{"level": "warn", "timestamp": true},
		"dns": map[string]any{
			"servers": []any{
				map[string]any{"tag": "dns-direct", "type": "udp", "server": "223.5.5.5"},
				map[string]any{"tag": "dns-proxy", "type": "https", "server": "1.1.1.1", "detour": "节点选择"},
			},
			"rules": []any{
				map[string]any{"rule_set": []string{"geosite-cn"}, "server": "dns-direct"},
			},
			"final": "dns-proxy",
		},
		"inbounds": []any{
			map[string]any{
				"type":        "mixed",
				"tag":         "mixed-in",
				"listen":      "127.0.0.1",
				"listen_port": 7897,
			},
			tunIn,
		},
		"outbounds": []any{
			map[string]any{"type": "selector", "tag": "节点选择", "outbounds": []string{ct.ProxyTag, "direct"}, "default": ct.ProxyTag},
			map[string]any{"type": "selector", "tag": "AI 服务", "outbounds": []string{"节点选择", ct.ProxyTag, "direct"}, "default": "节点选择"},
			map[string]any{"type": "selector", "tag": "Google / YouTube", "outbounds": []string{"节点选择", ct.ProxyTag, "direct"}, "default": "节点选择"},
			map[string]any{"type": "selector", "tag": "Telegram", "outbounds": []string{"节点选择", ct.ProxyTag, "direct"}, "default": "节点选择"},
			map[string]any{"type": "selector", "tag": "GitHub", "outbounds": []string{"节点选择", ct.ProxyTag, "direct"}, "default": "节点选择"},
			map[string]any{"type": "selector", "tag": "国内直连", "outbounds": []string{"direct", "节点选择"}, "default": "direct"},
			map[string]any{"type": "selector", "tag": "漏网之鱼", "outbounds": []string{"节点选择", "direct"}, "default": "节点选择"},
			map[string]any{
				"type":        "socks",
				"tag":         ct.ProxyTag,
				"server":      ct.SocksHost,
				"server_port": ct.SocksPort,
				"version":     "5",
			},
			map[string]any{
				"type": "direct",
				"tag":  "direct",
			},
		},
		"route": map[string]any{
			"auto_detect_interface":   true,
			"default_domain_resolver": "dns-direct",
			"rules":                   rules,
			"rule_set": []any{
				srs("geosite-ads", "geosite", "category-ads-all"),
				srs("geosite-ai", "geosite", "category-ai-!cn"),
				srs("geosite-google", "geosite", "google"),
				srs("geosite-youtube", "geosite", "youtube"),
				srs("geosite-telegram", "geosite", "telegram"),
				srs("geoip-telegram", "geoip", "telegram"),
				srs("geosite-github", "geosite", "github"),
				srs("geosite-cn", "geosite", "cn"),
				srs("geoip-cn", "geoip", "cn"),
			},
			"final": "漏网之鱼",
		},
	}
}

func setupSingboxNew(ct clientTarget, outPath string) (string, error) {
	if outPath == "" {
		outPath = filepath.Join(exportDir(), "singbox-"+sanitizeExitName(ct.NodeName)+".json")
	} else {
		outPath = expandHome(outPath)
	}
	b, err := json.MarshalIndent(generateSingboxConfig(ct), "", "  ")
	if err != nil {
		return "", err
	}
	b = append(b, '\n')
	if err := writeFileAtomic(outPath, b, 0600); err != nil {
		return "", err
	}
	return outPath, nil
}

func patchSingboxJSON(raw []byte, ct clientTarget) ([]byte, []string, error) {
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, nil, fmt.Errorf("不是合法的 JSON：%v", err)
	}
	var notes []string

	// 1. 找 direct 出站标签名并 upsert Tsubasa socks 出站
	directTag := "direct"
	outbounds, _ := cfg["outbounds"].([]any)
	foundSocks := false
	for i, item := range outbounds {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if t, _ := m["type"].(string); t == "direct" {
			if tag, _ := m["tag"].(string); tag != "" {
				directTag = tag
			}
		}
		if tag, _ := m["tag"].(string); tag == ct.ProxyTag {
			outbounds[i] = map[string]any{
				"type":        "socks",
				"tag":         ct.ProxyTag,
				"server":      ct.SocksHost,
				"server_port": ct.SocksPort,
				"version":     "5",
			}
			foundSocks = true
		}
	}
	if !foundSocks {
		outbounds = append(outbounds, map[string]any{
			"type":        "socks",
			"tag":         ct.ProxyTag,
			"server":      ct.SocksHost,
			"server_port": ct.SocksPort,
			"version":     "5",
		})
	}
	// 把新出站顺手挂进所有 selector 组的出站列表
	selUpdated := 0
	for _, item := range outbounds {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if t, _ := m["type"].(string); t == "selector" {
			list, _ := m["outbounds"].([]any)
			has := false
			for _, x := range list {
				if s, _ := x.(string); s == ct.ProxyTag {
					has = true
					break
				}
			}
			if !has {
				m["outbounds"] = append([]any{ct.ProxyTag}, list...)
				selUpdated++
			}
		}
	}
	cfg["outbounds"] = outbounds
	notes = append(notes, fmt.Sprintf("已写入 SOCKS5 出站 %s（%s:%d）", ct.ProxyTag, ct.SocksHost, ct.SocksPort))
	if selUpdated > 0 {
		notes = append(notes, fmt.Sprintf("已将 %s 加入 %d 个 selector 策略组", ct.ProxyTag, selUpdated))
	}

	// 2. 往 route.rules 靠前位置幂等插入防回环直连规则（放在 sniff/hijack-dns 之后）
	route, _ := cfg["route"].(map[string]any)
	if route == nil {
		route = map[string]any{}
	}
	oldRules, _ := route["rules"].([]any)
	antiLoop := map[string]any{"outbound": directTag}
	if len(ct.SrvCIDRs) > 0 {
		antiLoop["ip_cidr"] = toAnySlice(ct.SrvCIDRs)
	}
	if ct.SrvDomain != "" {
		antiLoop["domain"] = []any{ct.SrvDomain}
	}
	if len(antiLoop) > 1 {
		// 先过滤掉相同防回环规则避免重复
		var cleaned []any
		for _, r := range oldRules {
			if isSameAntiLoopRule(r, ct, directTag) {
				continue
			}
			cleaned = append(cleaned, r)
		}
		insertAt := 0
		for insertAt < len(cleaned) {
			rm, ok := cleaned[insertAt].(map[string]any)
			if !ok {
				break
			}
			act, _ := rm["action"].(string)
			if act == "sniff" || act == "hijack-dns" {
				insertAt++
				continue
			}
			break
		}
		newRules := make([]any, 0, len(cleaned)+1)
		newRules = append(newRules, cleaned[:insertAt]...)
		newRules = append(newRules, antiLoop)
		newRules = append(newRules, cleaned[insertAt:]...)
		route["rules"] = newRules
		notes = append(notes, fmt.Sprintf("已在 route.rules 顶部写入防回环直连规则（→ %s）", directTag))
	}
	cfg["route"] = route

	// 3. 修改所有 TUN 入站：stack=system + route_exclude_address
	inbounds, _ := cfg["inbounds"].([]any)
	tunCount := 0
	for _, item := range inbounds {
		m, ok := item.(map[string]any)
		if !ok {
			continue
		}
		if t, _ := m["type"].(string); t == "tun" {
			m["stack"] = "system"
			excl := toStringSlice(m["route_exclude_address"])
			for _, cidr := range ct.SrvCIDRs {
				excl = appendUnique(excl, cidr)
			}
			if len(excl) > 0 {
				m["route_exclude_address"] = toAnySlice(excl)
			}
			tunCount++
		}
	}
	if tunCount > 0 {
		cfg["inbounds"] = inbounds
		notes = append(notes, fmt.Sprintf("已修复 %d 个 TUN 入站（stack=system + route_exclude_address）", tunCount))
	}

	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	return append(out, '\n'), notes, nil
}

func isSameAntiLoopRule(r any, ct clientTarget, directTag string) bool {
	m, ok := r.(map[string]any)
	if !ok {
		return false
	}
	if ob, _ := m["outbound"].(string); ob != directTag {
		return false
	}
	if len(ct.SrvCIDRs) > 0 {
		ips := toStringSlice(m["ip_cidr"])
		if len(ips) == len(ct.SrvCIDRs) && len(m) <= 3 {
			allMatch := true
			for i := range ips {
				if ips[i] != ct.SrvCIDRs[i] {
					allMatch = false
					break
				}
			}
			if allMatch {
				return true
			}
		}
	}
	return false
}

func setupSingboxPatch(ct clientTarget, path string) (string, []string, error) {
	path = expandHome(path)
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	patched, notes, err := patchSingboxJSON(raw, ct)
	if err != nil {
		return "", nil, err
	}
	bak, err := backupFile(path)
	if err != nil {
		return "", nil, fmt.Errorf("备份原文件失败：%v", err)
	}
	if err := writeFileAtomic(path, patched, 0600); err != nil {
		return bak, nil, err
	}
	return bak, notes, nil
}

// ── 2. Clash / Clash Verge / mihomo ──────────────────────

func generateClashYAML(ct clientTarget) string {
	var b strings.Builder
	qTag := strconv.Quote(ct.ProxyTag)
	b.WriteString("# 由 tsubasactl 自动生成的基础分流模板，可直接导入 Clash Verge / mihomo / FlClash\n")
	b.WriteString("mixed-port: 7897\n")
	b.WriteString("allow-lan: false\n")
	b.WriteString("mode: rule\n")
	b.WriteString("log-level: warning\n")
	b.WriteString("ipv6: true\n\n")
	b.WriteString("dns:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  enhanced-mode: fake-ip\n")
	b.WriteString("  fake-ip-range: 198.18.0.1/16\n")
	b.WriteString("  fake-ip-filter:\n")
	b.WriteString("    - '*.lan'\n")
	b.WriteString("    - '*.local'\n")
	if ct.SrvDomain != "" {
		fmt.Fprintf(&b, "    - %s\n", strconv.Quote(ct.SrvDomain))
	}
	b.WriteString("  default-nameserver:\n")
	b.WriteString("    - 223.5.5.5\n")
	b.WriteString("    - 119.29.29.29\n")
	b.WriteString("  nameserver:\n")
	b.WriteString("    - https://doh.pub/dns-query\n")
	b.WriteString("    - https://dns.alidns.com/dns-query\n")
	b.WriteString("  fallback:\n")
	b.WriteString("    - https://1.1.1.1/dns-query\n")
	b.WriteString("    - https://8.8.8.8/dns-query\n\n")
	b.WriteString("tun:\n")
	b.WriteString("  enable: true\n")
	b.WriteString("  stack: system\n")
	b.WriteString("  auto-route: true\n")
	b.WriteString("  auto-detect-interface: true\n")
	b.WriteString("  dns-hijack:\n")
	b.WriteString("    - any:53\n")
	if len(ct.SrvCIDRs) > 0 {
		b.WriteString("  route-exclude-address:\n")
		for _, c := range ct.SrvCIDRs {
			fmt.Fprintf(&b, "    - %s\n", c)
		}
	}
	b.WriteString("\nproxies:\n")
	fmt.Fprintf(&b, "  - {name: %s, type: socks5, server: %s, port: %d, udp: true}\n\n",
		qTag, ct.SocksHost, ct.SocksPort)
	b.WriteString("proxy-groups:\n")
	fmt.Fprintf(&b, "  - name: 节点选择\n    type: select\n    proxies:\n      - %s\n      - DIRECT\n", qTag)
	fmt.Fprintf(&b, "  - name: AI 服务\n    type: select\n    proxies:\n      - 节点选择\n      - %s\n      - DIRECT\n", qTag)
	fmt.Fprintf(&b, "  - name: Google / YouTube\n    type: select\n    proxies:\n      - 节点选择\n      - %s\n      - DIRECT\n", qTag)
	fmt.Fprintf(&b, "  - name: Telegram\n    type: select\n    proxies:\n      - 节点选择\n      - %s\n      - DIRECT\n", qTag)
	fmt.Fprintf(&b, "  - name: GitHub\n    type: select\n    proxies:\n      - 节点选择\n      - %s\n      - DIRECT\n", qTag)
	b.WriteString("  - name: 广告拦截\n    type: select\n    proxies:\n      - REJECT\n      - DIRECT\n")
	b.WriteString("  - name: 国内直连\n    type: select\n    proxies:\n      - DIRECT\n      - 节点选择\n")
	b.WriteString("  - name: 漏网之鱼\n    type: select\n    proxies:\n      - 节点选择\n      - DIRECT\n\n")

	b.WriteString("rule-providers:\n")
	mrs := func(name, behavior, kind, file string) {
		fmt.Fprintf(&b, "  %s:\n    type: http\n    behavior: %s\n    format: mrs\n    url: https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/%s/%s.mrs\n    path: ./ruleset/%s.mrs\n    interval: 86400\n",
			name, behavior, kind, file, name)
	}
	mrs("ads", "domain", "geosite", "category-ads-all")
	mrs("ai", "domain", "geosite", "category-ai-!cn")
	mrs("google", "domain", "geosite", "google")
	mrs("youtube", "domain", "geosite", "youtube")
	mrs("telegram-domain", "domain", "geosite", "telegram")
	mrs("telegram-ip", "ipcidr", "geoip", "telegram")
	mrs("github", "domain", "geosite", "github")
	mrs("cn-domain", "domain", "geosite", "cn")
	mrs("cn-ip", "ipcidr", "geoip", "cn")

	b.WriteString("\nrules:\n")
	for _, c := range ct.SrvCIDRs {
		fmt.Fprintf(&b, "  - IP-CIDR,%s,DIRECT,no-resolve\n", c)
	}
	if ct.SrvDomain != "" {
		fmt.Fprintf(&b, "  - DOMAIN,%s,DIRECT\n", ct.SrvDomain)
	}
	b.WriteString("  - IP-CIDR,127.0.0.0/8,DIRECT,no-resolve\n")
	b.WriteString("  - GEOIP,PRIVATE,DIRECT,no-resolve\n")
	b.WriteString("  - RULE-SET,ads,广告拦截\n")
	b.WriteString("  - RULE-SET,ai,AI 服务\n")
	b.WriteString("  - RULE-SET,youtube,Google / YouTube\n")
	b.WriteString("  - RULE-SET,google,Google / YouTube\n")
	b.WriteString("  - RULE-SET,telegram-domain,Telegram\n")
	b.WriteString("  - RULE-SET,telegram-ip,Telegram,no-resolve\n")
	b.WriteString("  - RULE-SET,github,GitHub\n")
	b.WriteString("  - RULE-SET,cn-domain,国内直连\n")
	b.WriteString("  - RULE-SET,cn-ip,国内直连,no-resolve\n")
	b.WriteString("  - MATCH,漏网之鱼\n")
	return b.String()
}

func setupClashNew(ct clientTarget, outPath string) (string, error) {
	if outPath == "" {
		outPath = filepath.Join(exportDir(), "clash-"+sanitizeExitName(ct.NodeName)+".yaml")
	} else {
		outPath = expandHome(outPath)
	}
	if err := writeFileAtomic(outPath, []byte(generateClashYAML(ct)), 0600); err != nil {
		return "", err
	}
	return outPath, nil
}

const clashMarker = "# tsubasactl"

// 幂等修改已有 Clash / mihomo YAML，保留原文件所有注释和结构
func patchClashYAML(raw string, ct clientTarget) (string, []string) {
	var notes []string
	// 先清除之前 tsubasactl 写入的标记行，保证幂等无重复
	inLines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	var lines []string
	for _, ln := range inLines {
		if strings.Contains(ln, clashMarker) {
			// 如果是修改过的 stack 行，保留原缩进，待会重新统一处理
			if strings.HasPrefix(strings.TrimSpace(ln), "stack:") {
				lines = append(lines, strings.TrimRight(strings.Split(ln, clashMarker)[0], " \t"))
			}
			continue
		}
		lines = append(lines, ln)
	}

	var out []string
	section := ""
	hasProxies := false
	hasRules := false
	hasTun := false
	tunHasExcl := false
	tunStackFixed := false
	groupsInjected := 0
	inSelectGroup := false

	proxyEntry := fmt.Sprintf("  - {name: %s, type: socks5, server: %s, port: %d, udp: true} %s",
		strconv.Quote(ct.ProxyTag), ct.SocksHost, ct.SocksPort, clashMarker)

	var ruleEntries []string
	for _, c := range ct.SrvCIDRs {
		ruleEntries = append(ruleEntries, fmt.Sprintf("  - IP-CIDR,%s,DIRECT,no-resolve %s", c, clashMarker))
	}
	if ct.SrvDomain != "" {
		ruleEntries = append(ruleEntries, fmt.Sprintf("  - DOMAIN,%s,DIRECT %s", ct.SrvDomain, clashMarker))
	}

	for i := 0; i < len(lines); i++ {
		ln := lines[i]
		trimmed := strings.TrimSpace(ln)
		isTop := len(ln) > 0 && ln[0] != ' ' && ln[0] != '\t' && ln[0] != '#' && strings.Contains(ln, ":")

		// 如果离开 tun 块时原文件没写 route-exclude-address，顺手补进 tun 块末尾
		if isTop && section == "tun" && !tunHasExcl && len(ct.SrvCIDRs) > 0 {
			out = append(out, "  route-exclude-address: "+clashMarker)
			for _, c := range ct.SrvCIDRs {
				out = append(out, fmt.Sprintf("    - %s %s", c, clashMarker))
			}
			tunHasExcl = true
		}

		if isTop {
			key := strings.TrimSpace(strings.SplitN(ln, ":", 2)[0])
			section = key
			inSelectGroup = false
			switch key {
			case "proxies":
				hasProxies = true
				out = append(out, ln)
				out = append(out, proxyEntry)
				continue
			case "rules":
				hasRules = true
				out = append(out, ln)
				out = append(out, ruleEntries...)
				continue
			case "tun":
				hasTun = true
				out = append(out, ln)
				continue
			}
		}

		if section == "tun" {
			if strings.HasPrefix(trimmed, "stack:") {
				indent := ln[:len(ln)-len(strings.TrimLeft(ln, " \t"))]
				out = append(out, fmt.Sprintf("%sstack: system %s", indent, clashMarker))
				tunStackFixed = true
				continue
			}
			if strings.HasPrefix(trimmed, "route-exclude-address:") {
				tunHasExcl = true
				out = append(out, ln)
				indent := ln[:len(ln)-len(strings.TrimLeft(ln, " \t"))]
				for _, c := range ct.SrvCIDRs {
					out = append(out, fmt.Sprintf("%s  - %s %s", indent, c, clashMarker))
				}
				continue
			}
		}

		if section == "proxy-groups" {
			if strings.HasPrefix(trimmed, "- name:") || strings.HasPrefix(trimmed, "- {") {
				inSelectGroup = false
			}
			if trimmed == "type: select" {
				inSelectGroup = true
			}
			if inSelectGroup && trimmed == "proxies:" {
				out = append(out, ln)
				indent := ln[:len(ln)-len(strings.TrimLeft(ln, " \t"))]
				out = append(out, fmt.Sprintf("%s  - %s %s", indent, strconv.Quote(ct.ProxyTag), clashMarker))
				groupsInjected++
				inSelectGroup = false
				continue
			}
		}

		out = append(out, ln)
	}

	if section == "tun" && !tunHasExcl && len(ct.SrvCIDRs) > 0 {
		out = append(out, "  route-exclude-address: "+clashMarker)
		for _, c := range ct.SrvCIDRs {
			out = append(out, fmt.Sprintf("    - %s %s", c, clashMarker))
		}
		tunHasExcl = true
	}

	if !hasProxies {
		out = append(out, "", "proxies:", proxyEntry)
	}
	if !hasRules && len(ruleEntries) > 0 {
		out = append(out, "", "rules:")
		out = append(out, ruleEntries...)
	}

	notes = append(notes, fmt.Sprintf("已写入 SOCKS5 节点 %s（%s:%d）", ct.ProxyTag, ct.SocksHost, ct.SocksPort))
	if groupsInjected > 0 {
		notes = append(notes, fmt.Sprintf("已自动挂入 %d 个 select 代理组", groupsInjected))
	} else {
		notes = append(notes, "未匹配到多行 select 代理组（若使用单行分组，请在分组里手动勾选该节点）")
	}
	notes = append(notes, "已在 rules 最顶部插入防回环 DIRECT 规则")
	if hasTun {
		if tunStackFixed {
			notes = append(notes, "已将 tun.stack 设为 system 并写入 route-exclude-address")
		} else {
			notes = append(notes, "已在 tun 块补入 route-exclude-address")
		}
	}
	return strings.TrimRight(strings.Join(out, "\n"), "\n") + "\n", notes
}

func discoverClashProfiles() []string {
	h, err := os.UserHomeDir()
	if err != nil {
		return nil
	}
	var dirs []string
	switch runtime.GOOS {
	case "darwin":
		dirs = []string{
			filepath.Join(h, "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev/profiles"),
			filepath.Join(h, ".config/mihomo"),
			filepath.Join(h, ".config/clash"),
		}
	case "windows":
		if app := os.Getenv("APPDATA"); app != "" {
			dirs = append(dirs, filepath.Join(app, "io.github.clash-verge-rev.clash-verge-rev", "profiles"))
		}
	default:
		dirs = []string{
			filepath.Join(h, ".config/clash-verge/profiles"),
			filepath.Join(h, ".local/share/io.github.clash-verge-rev.clash-verge-rev/profiles"),
			filepath.Join(h, ".config/mihomo"),
		}
	}
	var res []string
	for _, d := range dirs {
		entries, err := os.ReadDir(d)
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() {
				continue
			}
			low := strings.ToLower(e.Name())
			if (strings.HasSuffix(low, ".yaml") || strings.HasSuffix(low, ".yml")) && !strings.Contains(low, ".bak-") {
				res = append(res, filepath.Join(d, e.Name()))
				if len(res) >= 12 {
					return res
				}
			}
		}
	}
	return res
}

func setupClashPatch(ct clientTarget, path string) (string, []string, error) {
	path = expandHome(path)
	b, err := os.ReadFile(path)
	if err != nil {
		return "", nil, err
	}
	patched, notes := patchClashYAML(string(b), ct)
	bak, err := backupFile(path)
	if err != nil {
		return "", nil, fmt.Errorf("备份原文件失败：%v", err)
	}
	if err := writeFileAtomic(path, []byte(patched), 0600); err != nil {
		return bak, nil, err
	}
	return bak, notes, nil
}

// ── 3. v2rayN ────────────────────────────────────────────

func v2raynSocksLink(ct clientTarget) string {
	return fmt.Sprintf("socks://%s:%d#%s", ct.SocksHost, ct.SocksPort, url.QueryEscape(ct.ProxyTag))
}

func v2raynAntiLoopRule(ct clientTarget) map[string]any {
	r := map[string]any{
		"Id":          fmt.Sprintf("tsubasactl-%x", sha256.Sum256([]byte(ct.SrvHost)))[:18],
		"Remarks":     "Tsubasa防回环直连(" + ct.SrvHost + ")",
		"Enabled":     true,
		"OutboundTag": "direct",
	}
	if len(ct.SrvCIDRs) > 0 {
		r["Ip"] = ct.SrvCIDRs
	}
	if ct.SrvDomain != "" {
		r["Domain"] = []string{"full:" + ct.SrvDomain}
	}
	return r
}

func generateV2rayNRules(ct clientTarget) []any {
	rules := []any{}
	if len(ct.SrvCIDRs) > 0 || ct.SrvDomain != "" {
		rules = append(rules, v2raynAntiLoopRule(ct))
	}
	rules = append(rules,
		map[string]any{
			"Id":          "tsubasactl-ads",
			"Remarks":     "广告与跟踪拦截",
			"Enabled":     true,
			"OutboundTag": "block",
			"Domain":      []string{"geosite:category-ads-all"},
		},
		map[string]any{
			"Id":          "tsubasactl-private",
			"Remarks":     "局域网与私有地址直连",
			"Enabled":     true,
			"OutboundTag": "direct",
			"Domain":      []string{"geosite:private"},
			"Ip":          []string{"geoip:private"},
		},
		map[string]any{
			"Id":          "tsubasactl-ai",
			"Remarks":     "AI服务走代理",
			"Enabled":     true,
			"OutboundTag": "proxy",
			"Domain":      []string{"geosite:category-ai-!cn", "geosite:openai", "geosite:anthropic"},
		},
		map[string]any{
			"Id":          "tsubasactl-google",
			"Remarks":     "Google与YouTube走代理",
			"Enabled":     true,
			"OutboundTag": "proxy",
			"Domain":      []string{"geosite:google", "geosite:youtube"},
		},
		map[string]any{
			"Id":          "tsubasactl-telegram",
			"Remarks":     "Telegram走代理",
			"Enabled":     true,
			"OutboundTag": "proxy",
			"Domain":      []string{"geosite:telegram"},
			"Ip":          []string{"geoip:telegram"},
		},
		map[string]any{
			"Id":          "tsubasactl-github",
			"Remarks":     "GitHub与境外常用走代理",
			"Enabled":     true,
			"OutboundTag": "proxy",
			"Domain":      []string{"geosite:github", "geosite:geolocation-!cn"},
		},
		map[string]any{
			"Id":          "tsubasactl-cn-domain",
			"Remarks":     "国内域名直连",
			"Enabled":     true,
			"OutboundTag": "direct",
			"Domain":      []string{"geosite:cn", "geosite:apple-cn", "geosite:google-cn"},
		},
		map[string]any{
			"Id":          "tsubasactl-cn-ip",
			"Remarks":     "国内IP直连",
			"Enabled":     true,
			"OutboundTag": "direct",
			"Ip":          []string{"geoip:cn"},
		},
		map[string]any{
			"Id":          "tsubasactl-final",
			"Remarks":     "漏网之鱼走代理",
			"Enabled":     true,
			"OutboundTag": "proxy",
			"Port":        "0-65535",
		},
	)
	return rules
}

func setupV2rayNNew(ct clientTarget, outDir string) (string, string, error) {
	if outDir == "" {
		outDir = filepath.Join(exportDir(), "v2rayn-"+sanitizeExitName(ct.NodeName))
	} else {
		outDir = expandHome(outDir)
	}
	if err := os.MkdirAll(outDir, 0700); err != nil {
		return "", "", err
	}
	link := v2raynSocksLink(ct)
	if err := writeFileAtomic(filepath.Join(outDir, "socks-link.txt"), []byte(link+"\n"), 0600); err != nil {
		return "", "", err
	}
	rb, _ := json.MarshalIndent(generateV2rayNRules(ct), "", "  ")
	if err := writeFileAtomic(filepath.Join(outDir, "routing-rules.json"), append(rb, '\n'), 0600); err != nil {
		return "", "", err
	}
	sb, _ := json.MarshalIndent(generateSingboxConfig(ct), "", "  ")
	if err := writeFileAtomic(filepath.Join(outDir, "custom-singbox.json"), append(sb, '\n'), 0600); err != nil {
		return "", "", err
	}
	readme := fmt.Sprintf(`v2rayN 零配置导入指南（对应节点 %s）：

方式 A（推荐，保留 v2rayN 完整界面分流）：
  1. 复制下方链接，在 v2rayN 里点「服务器 → 从剪贴板导入批量 URL」导入 SOCKS5 节点：
     %s
  2. 打开「设置 → 路由设置 → 添加」，点「导入规则」，选择本目录下的 routing-rules.json 并启用。
  3. 如果开启 TUN 模式，在「设置 → Tun 模式设置」里将协议栈设为 system，路由排除地址填入：%s

方式 B（一步自定义配置）：
  在 v2rayN 里点「服务器 → 添加自定义配置服务器」，选择本目录下的 custom-singbox.json，核心类型选 sing_box。
`, ct.NodeName, link, strings.Join(ct.SrvCIDRs, ", "))
	_ = writeFileAtomic(filepath.Join(outDir, "README.txt"), []byte(readme), 0600)
	return outDir, link, nil
}

func discoverV2rayNConfig() string {
	h, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	var cands []string
	switch runtime.GOOS {
	case "darwin":
		cands = []string{
			filepath.Join(h, "Library/Application Support/v2rayN/guiConfigs/guiNConfig.json"),
		}
	case "windows":
		if app := os.Getenv("APPDATA"); app != "" {
			cands = append(cands, filepath.Join(app, "v2rayN", "guiConfigs", "guiNConfig.json"))
		}
		if local := os.Getenv("LOCALAPPDATA"); local != "" {
			cands = append(cands, filepath.Join(local, "v2rayN", "guiConfigs", "guiNConfig.json"))
		}
	default:
		cands = []string{
			filepath.Join(h, ".local/share/v2rayN/guiConfigs/guiNConfig.json"),
			filepath.Join(h, ".config/v2rayN/guiConfigs/guiNConfig.json"),
		}
	}
	for _, p := range cands {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

func patchV2rayNConfigJSON(raw []byte, ct clientTarget) ([]byte, []string, error) {
	// 情况 1：用户传入的是 v2rayN 导出的规则集数组 JSON
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "[") {
		var arr []any
		if err := json.Unmarshal(raw, &arr); err != nil {
			return nil, nil, fmt.Errorf("不是合法的规则 JSON：%v", err)
		}
		rule := v2raynAntiLoopRule(ct)
		ruleID, _ := rule["Id"].(string)
		var cleaned []any
		for _, it := range arr {
			if m, ok := it.(map[string]any); ok {
				if id, _ := m["Id"].(string); id == ruleID {
					continue
				}
			}
			cleaned = append(cleaned, it)
		}
		outArr := append([]any{rule}, cleaned...)
		b, _ := json.MarshalIndent(outArr, "", "  ")
		return append(b, '\n'), []string{"已在 v2rayN 规则集顶部写入防回环直连规则"}, nil
	}

	// 情况 2：v2rayN 主配置 guiNConfig.json
	var cfg map[string]any
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, nil, fmt.Errorf("不是合法的 JSON：%v", err)
	}
	tm, _ := cfg["TunModeItem"].(map[string]any)
	if tm == nil {
		return nil, nil, errors.New("未在 JSON 中找到 TunModeItem 字段，请确认传入的是 guiNConfig.json 或规则集 JSON")
	}
	tm["Stack"] = "system"
	excl := toStringSlice(tm["RouteExcludeAddress"])
	for _, c := range ct.SrvCIDRs {
		excl = appendUnique(excl, c)
	}
	if len(excl) > 0 {
		tm["RouteExcludeAddress"] = toAnySlice(excl)
	}
	cfg["TunModeItem"] = tm
	b, _ := json.MarshalIndent(cfg, "", "  ")
	notes := []string{
		"已修改 guiNConfig.json：TunModeItem.Stack = system",
		fmt.Sprintf("已将 %s 写入 TunModeItem.RouteExcludeAddress", strings.Join(ct.SrvCIDRs, ", ")),
	}
	return append(b, '\n'), notes, nil
}

// 若同目录存在 guiNDB.db 且本机有 sqlite3，自动备份并幂等写入 SOCKS5 节点 + 当前激活路由集防回环规则
func patchV2rayNDB(dbPath string, ct clientTarget) (string, []string, error) {
	if _, err := exec.LookPath("sqlite3"); err != nil {
		return "", nil, nil
	}
	bak, err := backupFile(dbPath)
	if err != nil {
		return "", nil, err
	}
	var notes []string

	// 1. 幂等写入/更新 SOCKS5 节点（EConfigType.SOCKS = 4）
	idxID := fmt.Sprintf("tsb%x", sha256.Sum256([]byte("profile:"+ct.ProxyTag)))[:19]
	sqlEscape := func(s string) string { return strings.ReplaceAll(s, "'", "''") }
	qUpsert := fmt.Sprintf(`
DELETE FROM ProfileItem WHERE IndexId='%s' OR (ConfigType=4 AND Address='%s' AND Port=%d AND Remarks='%s');
INSERT INTO ProfileItem (IndexId, ConfigType, ConfigVersion, Address, Port, Remarks, MuxEnabled)
VALUES ('%s', 4, 2, '%s', %d, '%s', 0);
`, sqlEscape(idxID), sqlEscape(ct.SocksHost), ct.SocksPort, sqlEscape(ct.ProxyTag),
		sqlEscape(idxID), sqlEscape(ct.SocksHost), ct.SocksPort, sqlEscape(ct.ProxyTag))
	if out, err := exec.Command("sqlite3", dbPath, qUpsert).CombinedOutput(); err != nil {
		return bak, nil, fmt.Errorf("写入 ProfileItem 失败：%s", strings.TrimSpace(string(out)))
	}
	notes = append(notes, fmt.Sprintf("已写入 v2rayN 节点库（ProfileItem）：%s → %s:%d", ct.ProxyTag, ct.SocksHost, ct.SocksPort))

	// 2. 给当前激活的 RoutingItem 顶部注入防回环规则
	out, err := exec.Command("sqlite3", "-separator", "\t", dbPath,
		"SELECT Id, COALESCE(RuleSet,'[]') FROM RoutingItem WHERE IsActive=1 LIMIT 1;").CombinedOutput()
	if err == nil && strings.TrimSpace(string(out)) != "" {
		parts := strings.SplitN(strings.TrimRight(string(out), "\r\n"), "\t", 2)
		if len(parts) == 2 && parts[0] != "" {
			rid, rsRaw := parts[0], parts[1]
			var arr []any
			if json.Unmarshal([]byte(rsRaw), &arr) == nil {
				rule := v2raynAntiLoopRule(ct)
				ruleID, _ := rule["Id"].(string)
				var cleaned []any
				for _, it := range arr {
					if m, ok := it.(map[string]any); ok {
						if id, _ := m["Id"].(string); id == ruleID {
							continue
						}
					}
					cleaned = append(cleaned, it)
				}
				newArr := append([]any{rule}, cleaned...)
				nb, _ := json.Marshal(newArr)
				qRule := fmt.Sprintf("UPDATE RoutingItem SET RuleSet='%s', RuleNum=%d WHERE Id='%s';",
					sqlEscape(string(nb)), len(newArr), sqlEscape(rid))
				if uout, uerr := exec.Command("sqlite3", dbPath, qRule).CombinedOutput(); uerr != nil {
					notes = append(notes, "更新 RoutingItem 失败（不影响节点）："+strings.TrimSpace(string(uout)))
				} else {
					notes = append(notes, "已向当前激活的 v2rayN 路由规则集顶部写入防回环直连规则")
				}
			}
		}
	}
	return bak, notes, nil
}

func setupV2rayNPatch(ct clientTarget, path string) ([]string, []string, error) {
	if path == "" {
		path = discoverV2rayNConfig()
	}
	if path == "" {
		return nil, nil, errors.New("未自动找到 v2rayN 的 guiNConfig.json，请手动传入配置文件路径")
	}
	path = expandHome(path)
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, err
	}
	patched, notes, err := patchV2rayNConfigJSON(raw, ct)
	if err != nil {
		return nil, nil, err
	}
	bak, err := backupFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("备份原文件失败：%v", err)
	}
	if err := writeFileAtomic(path, patched, 0600); err != nil {
		return []string{bak}, nil, err
	}
	baks := []string{bak}

	// 如果是 guiNConfig.json 且旁边有 guiNDB.db，顺手同步节点和路由规则
	if strings.EqualFold(filepath.Base(path), "guiNConfig.json") {
		dbPath := filepath.Join(filepath.Dir(path), "guiNDB.db")
		if _, err := os.Stat(dbPath); err == nil {
			dbBak, dbNotes, dbErr := patchV2rayNDB(dbPath, ct)
			if dbBak != "" {
				baks = append(baks, dbBak)
			}
			if dbErr != nil {
				warn("guiNDB.db 未能自动写入（请先退出 v2rayN 防锁库）：%v", dbErr)
			} else if len(dbNotes) > 0 {
				notes = append(notes, dbNotes...)
			} else {
				notes = append(notes, "当前系统无 sqlite3，请手动在 v2rayN 导入节点链接："+v2raynSocksLink(ct))
			}
		}
	}
	return baks, notes, nil
}

// ── 公共工具与交互入口 ───────────────────────────────────

func toStringSlice(v any) []string {
	arr, _ := v.([]any)
	var out []string
	for _, x := range arr {
		if s, ok := x.(string); ok && strings.TrimSpace(s) != "" {
			out = append(out, s)
		}
	}
	return out
}

func toAnySlice(ss []string) []any {
	out := make([]any, 0, len(ss))
	for _, s := range ss {
		out = append(out, s)
	}
	return out
}

func appendUnique(ss []string, val string) []string {
	for _, s := range ss {
		if s == val {
			return ss
		}
	}
	return append(ss, val)
}

func menuSetupThirdParty(st *State) {
	ct, err := buildClientTarget(st)
	if err != nil {
		fail("%v", err)
		return
	}
	hr()
	info("当前节点：%s（服务器 %s → 本地代理 %s:%d）", ct.NodeName, ct.SrvHost, ct.SocksHost, ct.SocksPort)
	cIdx := choose([]string{
		"sing-box（JSON 配置）",
		"Clash / Clash Verge / mihomo（YAML 配置）",
		"v2rayN（guiNConfig.json / 规则集 / 节点导入）",
	}, 1)
	if cIdx < 0 {
		return
	}
	mIdx := choose([]string{
		"路径 1：零配置生成（从零生成可直接导入/运行的完整配置）",
		"路径 2：修改已有配置（自动备份后无损写入节点、防回环与 TUN 排除）",
	}, 1)
	if mIdx < 0 {
		return
	}

	switch cIdx {
	case 0: // sing-box
		if mIdx == 0 {
			defOut := filepath.Join(exportDir(), "singbox-"+sanitizeExitName(ct.NodeName)+".json")
			outPath := ask("保存路径", defOut)
			saved, err := setupSingboxNew(ct, outPath)
			if err != nil {
				fail("生成失败：%v", err)
				return
			}
			ok("sing-box 完整配置已生成：%s", saved)
			info("启动方式：sing-box run -c %s（如开 TUN 请用管理员/sudo 运行）", saved)
		} else {
			p := ask("粘贴已有 sing-box 配置文件路径", "")
			if p == "" {
				return
			}
			bak, notes, err := setupSingboxPatch(ct, p)
			if err != nil {
				fail("修改失败：%v", err)
				return
			}
			ok("sing-box 配置已修改完成（原文件备份：%s）", bak)
			for _, n := range notes {
				info("  - %s", n)
			}
		}

	case 1: // clash
		if mIdx == 0 {
			defOut := filepath.Join(exportDir(), "clash-"+sanitizeExitName(ct.NodeName)+".yaml")
			outPath := ask("保存路径", defOut)
			saved, err := setupClashNew(ct, outPath)
			if err != nil {
				fail("生成失败：%v", err)
				return
			}
			ok("Clash / mihomo 完整配置已生成：%s", saved)
			info("直接拖进 Clash Verge / FlClash「订阅 → 本地文件导入」即可使用")
		} else {
			cands := discoverClashProfiles()
			var target string
			if len(cands) > 0 {
				info("检测到以下本机 Clash 配置文件：")
				items := append(append([]string(nil), cands...), "手动输入其他文件路径")
				k := choose(items, 1)
				if k < 0 {
					return
				}
				if k < len(cands) {
					target = cands[k]
				}
			}
			if target == "" {
				target = ask("粘贴已有 Clash YAML 文件路径", "")
			}
			if target == "" {
				return
			}
			bak, notes, err := setupClashPatch(ct, target)
			if err != nil {
				fail("修改失败：%v", err)
				return
			}
			ok("Clash 配置已修改完成（原文件备份：%s）", bak)
			for _, n := range notes {
				info("  - %s", n)
			}
			info("回到 Clash Verge / mihomo 重载配置，选中节点「%s」即可", ct.ProxyTag)
		}

	case 2: // v2rayN
		if mIdx == 0 {
			defDir := filepath.Join(exportDir(), "v2rayn-"+sanitizeExitName(ct.NodeName))
			outDir := ask("导出目录", defDir)
			dir, link, err := setupV2rayNNew(ct, outDir)
			if err != nil {
				fail("生成失败：%v", err)
				return
			}
			ok("v2rayN 零配置导入包已生成：%s", dir)
			info("SOCKS5 节点导入链接：%s", link)
			info("路由规则文件：%s", filepath.Join(dir, "routing-rules.json"))
			info("自定义 sing-box 文件：%s", filepath.Join(dir, "custom-singbox.json"))
		} else {
			warn("修改 v2rayN 已有配置前，请先完全退出 v2rayN（否则退出时会覆盖磁盘配置）")
			if !confirm("已退出 v2rayN，继续修改？", true) {
				return
			}
			defCfg := discoverV2rayNConfig()
			p := ask("v2rayN 的 guiNConfig.json 或规则集 JSON 路径", defCfg)
			if p == "" {
				return
			}
			baks, notes, err := setupV2rayNPatch(ct, p)
			if err != nil {
				fail("修改失败：%v", err)
				return
			}
			ok("v2rayN 配置已修改完成（备份：%s）", strings.Join(baks, "、"))
			for _, n := range notes {
				info("  - %s", n)
			}
			info("重新打开 v2rayN，选中节点「%s」即可", ct.ProxyTag)
		}
	}
}

func runSetupCLI(st *State, args []string) error {
	if len(args) == 0 {
		menuSetupThirdParty(st)
		return nil
	}
	ct, err := buildClientTarget(st)
	if err != nil {
		return err
	}
	client := strings.ToLower(args[0])
	if len(args) < 2 {
		return fmt.Errorf("用法：tsb setup <singbox|clash|v2rayn> <new|patch> [路径]")
	}
	mode := strings.ToLower(args[1])
	var targetPath string
	for i := 2; i < len(args); i++ {
		if args[i] == "--out" || args[i] == "-o" {
			if i+1 < len(args) {
				targetPath = args[i+1]
				i++
			}
			continue
		}
		if targetPath == "" {
			targetPath = args[i]
		}
	}

	switch client {
	case "singbox", "sing-box", "sb":
		switch mode {
		case "new", "gen", "init":
			p, err := setupSingboxNew(ct, targetPath)
			if err != nil {
				return err
			}
			ok("sing-box 完整配置已生成：%s", p)
		case "patch", "edit", "mod":
			if targetPath == "" {
				return errors.New("请指定已有 sing-box JSON 文件路径：tsb setup singbox patch <config.json>")
			}
			bak, notes, err := setupSingboxPatch(ct, targetPath)
			if err != nil {
				return err
			}
			ok("sing-box 配置已修改（备份：%s）", bak)
			for _, n := range notes {
				info("  - %s", n)
			}
		default:
			return fmt.Errorf("不支持的模式 %q，请用 new 或 patch", mode)
		}

	case "clash", "mihomo", "verge":
		switch mode {
		case "new", "gen", "init":
			p, err := setupClashNew(ct, targetPath)
			if err != nil {
				return err
			}
			ok("Clash / mihomo 完整配置已生成：%s", p)
		case "patch", "edit", "mod":
			if targetPath == "" {
				return errors.New("请指定已有 Clash YAML 文件路径：tsb setup clash patch <profile.yaml>")
			}
			bak, notes, err := setupClashPatch(ct, targetPath)
			if err != nil {
				return err
			}
			ok("Clash 配置已修改（备份：%s）", bak)
			for _, n := range notes {
				info("  - %s", n)
			}
		default:
			return fmt.Errorf("不支持的模式 %q，请用 new 或 patch", mode)
		}

	case "v2rayn", "v2n":
		switch mode {
		case "new", "gen", "init":
			dir, link, err := setupV2rayNNew(ct, targetPath)
			if err != nil {
				return err
			}
			ok("v2rayN 零配置导入包已生成：%s", dir)
			info("节点链接：%s", link)
		case "patch", "edit", "mod":
			baks, notes, err := setupV2rayNPatch(ct, targetPath)
			if err != nil {
				return err
			}
			ok("v2rayN 配置已修改（备份：%s）", strings.Join(baks, "、"))
			for _, n := range notes {
				info("  - %s", n)
			}
		default:
			return fmt.Errorf("不支持的模式 %q，请用 new 或 patch", mode)
		}

	default:
		return fmt.Errorf("不支持的客户端 %q，可选 singbox、clash、v2rayn", client)
	}
	return nil
}
