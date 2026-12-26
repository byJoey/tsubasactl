package srvroute

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unicode"
)

func outLabel(name string) string {
	switch name {
	case "", "direct":
		return "直连"
	case "block":
		return "拦截"
	}
	return name
}

func dispWidth(s string) int {
	w := 0
	for _, r := range s {
		if r >= 0x2e80 {
			w += 2
		} else {
			w++
		}
	}
	return w
}

func pad(s string, w int) string {
	if d := w - dispWidth(s); d > 0 {
		return s + strings.Repeat(" ", d)
	}
	return s
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n-1]) + "…"
	}
	return s
}

func ruleLine(i int, r *Rule) string {
	label := r.Label
	if label == "" {
		label = "自定义"
	}
	return fmt.Sprintf("%d. %s → %s：%s", i+1, label, outLabel(r.Out), clip(strings.Join(r.Items, ", "), 60))
}

var reservedNames = map[string]bool{
	"direct": true, "block": true, "reject": true, "dns": true,
	"tsb-redir-v4": true, "tsb-redir-v6": true, testTag: true, "直连": true, "拦截": true,
}

func cleanName(s string) string {
	var b strings.Builder
	for _, r := range strings.TrimSpace(s) {
		switch {
		case unicode.IsSpace(r):
			b.WriteRune('-')
		case unicode.IsControl(r) || strings.ContainsRune("\"'\\:,，", r):
		default:
			b.WriteRune(r)
		}
	}
	return clip(strings.Trim(b.String(), "-"), 24)
}

func uniqueName(st *State, want string) string {
	base := cleanName(want)
	if base == "" || reservedNames[strings.ToLower(base)] {
		base = "node"
	}
	name := base
	for i := 2; findOut(st, name) != nil || reservedNames[strings.ToLower(name)]; i++ {
		name = fmt.Sprintf("%s-%d", base, i)
	}
	return name
}

func commit(st *State) bool {
	if st.Enabled {
		if err := tryConfig(st); err != nil {
			fail("%v", err)
			return false
		}
		if err := applyRoute(st); err != nil {
			fail("%v", err)
			return false
		}
		return true
	}
	if err := st.save(); err != nil {
		fail("保存配置失败：%v", err)
		return false
	}
	return true
}

func printStatus(st *State) {
	fmt.Fprintf(os.Stderr, "  分流状态：%s\n", statusLineStr(st))
	if len(st.Outbounds) > 0 {
		fmt.Fprintln(os.Stderr, "  已配置出站：")
		nw, kw := 0, 0
		for _, o := range st.Outbounds {
			nw, kw = max(nw, dispWidth(o.Name)), max(kw, dispWidth(o.Kind))
		}
		for _, o := range st.Outbounds {
			fmt.Fprintf(os.Stderr, "    %s  %s  %s\n", pad(o.Name, nw), pad(o.Kind, kw), o.Server)
		}
	}
	if len(st.Rules) > 0 {
		fmt.Fprintln(os.Stderr, "  分流规则（从上往下匹配）：")
		for i, r := range st.Rules {
			fmt.Fprintln(os.Stderr, "    "+ruleLine(i, r))
		}
	}
	if len(st.Outbounds) > 0 || len(st.Rules) > 0 {
		fmt.Fprintf(os.Stderr, "  其他流量 → %s\n", outLabel(finalOut(st)))
	}
}

func addWarp(st *State, license string) error {
	if err := ensureSingBox(); err != nil {
		return err
	}
	if existing := findOut(st, "warp"); existing != nil && existing.Warp != nil {
		if license != "" {
			if err := warpBind(existing, license); err != nil {
				return err
			}
			ok("WARP 授权码已绑定：%s", existing.Kind)
			return st.save()
		}
		return errors.New("已经存在 warp 出站，如需重注册请先删除")
	}
	info("正在注册免费 Cloudflare WARP 账号...")
	o, err := warpRegister()
	if err != nil {
		return err
	}
	if license != "" {
		if err := warpBind(o, license); err != nil {
			warn("WARP+ 授权码绑定失败（先按免费版保存）：%v", err)
		}
	}
	setWGPort(st, o)
	info("正在探测可用的 WARP 入口...")
	var bestExit exitInfo
	found := false
	for _, cand := range warpCandidates(o, true) {
		setWarpPeer(o, cand)
		if e, err := testOut(st, o, 1); err == nil {
			bestExit = e
			found = true
			break
		}
	}
	if !found && hasIPv6() {
		for _, cand := range warpCandidates(o, false) {
			setWarpPeer(o, cand)
			if e, err := testOut(st, o, 1); err == nil {
				bestExit = e
				found = true
				break
			}
		}
	}
	if !found {
		warpUnregister(o)
		return errors.New("所有 WARP 入口均测试失败，可能是机房封了 WireGuard UDP 端口")
	}
	st.Outbounds = append(st.Outbounds, o)
	if err := st.save(); err != nil {
		return err
	}
	ok("WARP 已添加（入口 %s，%s）", warpPeer(o), bestExit.String())
	if st.Enabled {
		if err := applyRoute(st); err != nil {
			return err
		}
	}
	return nil
}

func importOuts(st *State, raw, customName string, interactive bool) error {
	if err := ensureSingBox(); err != nil {
		return err
	}
	outs, errs := parseOutbounds(raw)
	for _, e := range errs {
		warn("跳过无效条目：%v", e)
	}
	if len(outs) == 0 {
		return errors.New("没有解析出可用的出站配置")
	}
	added := 0
	for _, o := range outs {
		if o.Kind == "AUTO" {
			info("探测代理类型：%s...", o.Server)
			if err := probeProxy(o); err != nil {
				warn("跳过 %s：%v", o.Server, err)
				continue
			}
		}
		if o.Endpoint {
			setWGPort(st, o)
		}
		name := customName
		if name == "" || len(outs) > 1 {
			name = o.Name
		}
		if name == "" {
			name = strings.ToLower(o.Kind)
		}
		o.Name = uniqueName(st, name)
		if interactive {
			if n := cleanName(ask("给这个出站起个名字（"+o.Kind+" "+o.Server+"）", o.Name)); n != "" && findOut(st, n) == nil && !reservedNames[strings.ToLower(n)] {
				o.Name = n
			}
		}
		info("正在校验并测试出站 %s（%s）...", o.Name, o.Kind)
		e, err := testOut(st, o, 1)
		if err != nil {
			warn("测试未通过：%v", err)
			if interactive && !confirm("仍然保存这个出站？", false) {
				continue
			}
		} else {
			ok("连通性正常：%s", e.String())
		}
		st.Outbounds = append(st.Outbounds, o)
		added++
	}
	if added == 0 {
		return errors.New("未添加任何出站")
	}
	if !commit(st) {
		return errors.New("应用分流配置失败")
	}
	ok("已保存 %d 个出站", added)
	return nil
}

func delOut(st *State, name string) error {
	idx := -1
	for i, o := range st.Outbounds {
		if o.Name == name {
			idx = i
			break
		}
	}
	if idx < 0 {
		return fmt.Errorf("找不到出站 %s", name)
	}
	old := st.Outbounds[idx]
	st.Outbounds = append(st.Outbounds[:idx], st.Outbounds[idx+1:]...)
	var kept []*Rule
	for _, r := range st.Rules {
		if r.Out != name {
			kept = append(kept, r)
		}
	}
	st.Rules = kept
	if st.Final == name {
		st.Final = "direct"
	}
	if len(st.Outbounds) == 0 && len(st.Rules) == 0 {
		st.Enabled = false
	}
	if old.Warp != nil {
		warpUnregister(old)
	}
	if err := applyRoute(st); err != nil {
		return err
	}
	ok("已删除出站 %s（关联规则已同步清理）", name)
	return nil
}

func pickTarget(st *State, prompt string) string {
	var labels []string
	var vals []string
	for _, o := range st.Outbounds {
		labels = append(labels, fmt.Sprintf("%s（%s）", o.Name, o.Kind))
		vals = append(vals, o.Name)
	}
	labels = append(labels, "直连（direct）", "拦截（block）")
	vals = append(vals, "direct", "block")
	fmt.Fprintln(os.Stderr, prompt)
	idx := choose(labels, 1)
	if idx < 0 {
		return ""
	}
	return vals[idx]
}

func addRuleMenu(st *State) {
	mode := choose([]string{"从常用预设选（AI / Google / 流媒体 / TikTok / 拦截回国等）", "手写域名 / geosite / geoip / IP 段规则"}, 1)
	switch mode {
	case -1:
		return
	case 0:
		var labels []string
		for _, p := range presets {
			labels = append(labels, fmt.Sprintf("[%s] %s", p.key, p.label))
		}
		idx := choose(labels, 1)
		if idx < 0 {
			return
		}
		p := presets[idx]
		target := pickTarget(st, "命中「"+p.label+"」后走哪个出站？")
		if target == "" {
			return
		}
		if err := addRule(st, p.items, target, p.label); err != nil {
			fail("%v", err)
		}
	case 1:
		info("逗号或空格分隔，例如：geosite:openai, claude.ai, 1.2.3.0/24")
		raw := ask("输入规则", "")
		if raw == "" {
			return
		}
		target := pickTarget(st, "命中后走哪个出站？")
		if target == "" {
			return
		}
		if err := addRule(st, raw, target, ""); err != nil {
			fail("%v", err)
		}
	}
}

func addRule(st *State, rawItems, target, label string) error {
	if target != "direct" && target != "block" && findOut(st, target) == nil {
		return fmt.Errorf("找不到出站 %s", target)
	}
	its, warns, err := parseItems(rawItems)
	for _, w := range warns {
		warn("%s", w)
	}
	if err != nil {
		return err
	}
	prev := append([]*Rule(nil), st.Rules...)
	st.Rules = append(st.Rules, &Rule{Label: label, Items: itemStrings(its), Out: target})
	if err := tryConfig(st); err != nil {
		st.Rules = prev
		return err
	}
	if st.Enabled {
		if err := applyRoute(st); err != nil {
			st.Rules = prev
			return err
		}
	} else if err := st.save(); err != nil {
		st.Rules = prev
		return err
	}
	ok("已添加规则：%s → %s", clip(strings.Join(itemStrings(its), ", "), 50), outLabel(target))
	return nil
}

func toggleSwitch(st *State, target bool) error {
	if target {
		if len(st.Outbounds) == 0 && len(st.Rules) == 0 {
			return errors.New("请先添加至少一个出站（如 WARP）或规则，再开启分流")
		}
		st.Enabled = true
		if err := applyRoute(st); err != nil {
			st.Enabled = false
			_ = st.save()
			return err
		}
		ok("服务端分流已开启（透明接管 tsubasa-tun 组出站 TCP 与 tsub0，零回环）")
		return nil
	}
	st.Enabled = false
	if err := applyRoute(st); err != nil {
		return err
	}
	ok("服务端分流已关闭（防火墙规则已清零、sing-box 已停止，已配出站和规则均保留）")
	return nil
}

func interactiveMenu(st *State) {
	for {
		fmt.Fprintln(os.Stderr, "\n══════════ Tsubasa 服务端出站分流 ══════════")
		printStatus(st)
		hr()
		toggleLabel := "开启服务端分流（立即接管出站生效）"
		if st.Enabled && svcActive(svcRoute) {
			toggleLabel = "关闭服务端分流（清规则停服务，保留配置）"
		}
		idx := choose([]string{
			toggleLabel,
			"一键添加 / 绑定 Cloudflare WARP",
			"添加落地出站（粘贴链接 / IP:端口:用户:密码 / JSON）",
			"添加分流规则（预设或自定义域名/IP）",
			"删除分流规则",
			"设置默认流量去向（当前：" + outLabel(finalOut(st)) + "）",
			"测试所有出站连通性与出口 IP",
			"删除出站",
		}, 1)
		switch idx {
		case -1:
			return
		case 0:
			want := !(st.Enabled && svcActive(svcRoute))
			if err := toggleSwitch(st, want); err != nil {
				fail("%v", err)
			}
		case 1:
			lic := ask("WARP+ 授权码（免费版直接回车）", "")
			if err := addWarp(st, lic); err != nil {
				fail("%v", err)
			} else if !st.Enabled && confirm("现在就开启服务端分流？", true) {
				if err := toggleSwitch(st, true); err != nil {
					fail("%v", err)
				}
			}
		case 2:
			info("支持 vless/vmess/trojan/ss/hysteria2/tuic/anytls/wireguard/socks5/http、IP:端口:用户:密码、JSON")
			raw := askPaste("粘贴出站配置")
			if raw == "" {
				continue
			}
			if err := importOuts(st, raw, "", true); err != nil {
				fail("%v", err)
			} else if !st.Enabled && confirm("现在就开启服务端分流？", true) {
				if err := toggleSwitch(st, true); err != nil {
					fail("%v", err)
				}
			}
		case 3:
			addRuleMenu(st)
		case 4:
			if len(st.Rules) == 0 {
				warn("还没有分流规则")
				continue
			}
			var ls []string
			for i, r := range st.Rules {
				ls = append(ls, strings.TrimPrefix(ruleLine(i, r), fmt.Sprintf("%d. ", i+1)))
			}
			if k := choose(ls, 1); k >= 0 {
				st.Rules = append(st.Rules[:k], st.Rules[k+1:]...)
				if commit(st) {
					ok("已删除规则")
				}
			}
		case 5:
			var labels []string
			var vals []string
			labels = append(labels, "直连（direct，推荐，按规则分流）")
			vals = append(vals, "direct")
			for _, o := range st.Outbounds {
				labels = append(labels, fmt.Sprintf("全局走 %s（%s）", o.Name, o.Kind))
				vals = append(vals, o.Name)
			}
			if k := choose(labels, 1); k >= 0 {
				st.Final = vals[k]
				if commit(st) {
					ok("其他流量默认去向已改为：%s", outLabel(st.Final))
				}
			}
		case 6:
			testAll(st, nil)
		case 7:
			if len(st.Outbounds) == 0 {
				warn("还没有出站")
				continue
			}
			var ls []string
			for _, o := range st.Outbounds {
				ls = append(ls, o.Name+"  "+o.Kind+"  "+o.Server)
			}
			if k := choose(ls, 1); k >= 0 && confirm("确定删除出站 "+st.Outbounds[k].Name+"？", false) {
				if err := delOut(st, st.Outbounds[k].Name); err != nil {
					fail("%v", err)
				}
			}
		}
	}
}

func usageRoute() {
	fmt.Fprint(os.Stderr, `Tsubasa 服务端出站分流（独立 sing-box 透明分流，关闭即零开销）
用法：
  tsb route                        打开交互分流菜单
  tsb route on | off               一键开启 / 关闭服务端分流
  tsb route status                 查看分流状态、出站与规则
  tsb route warp [WARP+授权码]     一键注册免费 WARP（可选绑授权码）
  tsb route out add <链接或配置>    导入代理出站（支持 14 种链接/JSON/WireGuard）
  tsb route out ls                 列出出站
  tsb route out test [出站名]      测试出站出口 IP 与延迟
  tsb route out rm <出站名>        删除出站
  tsb route rule preset <预设> <出站|direct|block>
                                   应用预设（ai/google/youtube/stream/tiktok/telegram/cn/ads/ipv4/ipv6）
  tsb route rule add <规则> <出站|direct|block>
                                   添加自定义规则（如 geosite:openai,claude.ai）
  tsb route rule rm <序号>         删除第 N 条规则
  tsb route final <direct|出站名>  设置未命中规则时的默认去向
`)
}

// Main 是 `tsb server-route ...` 的统一入口
func Main(args []string) int {
	st := loadState()
	if len(args) == 0 {
		interactiveMenu(st)
		return 0
	}
	switch args[0] {
	case "-h", "--help", "help":
		usageRoute()
		return 0
	case "status-line":
		fmt.Println(statusLineStr(st))
		return 0
	case "status":
		printStatus(st)
		return 0
	case "on", "enable", "start":
		if err := toggleSwitch(st, true); err != nil {
			fail("%v", err)
			return 1
		}
		return 0
	case "off", "disable", "stop":
		if err := toggleSwitch(st, false); err != nil {
			fail("%v", err)
			return 1
		}
		return 0
	case "fw-up":
		if err := fwUp(st); err != nil {
			fail("%v", err)
			return 1
		}
		return 0
	case "fw-down":
		fwDown()
		return 0
	case "uninstall":
		uninstallAll()
		return 0
	case "warp":
		lic := ""
		if len(args) > 1 {
			lic = args[1]
		}
		if err := addWarp(st, lic); err != nil {
			fail("%v", err)
			return 1
		}
		return 0
	case "final":
		if len(args) < 2 {
			fail("用法：tsb route final <direct|出站名>")
			return 1
		}
		t := args[1]
		if t != "direct" && findOut(st, t) == nil {
			fail("找不到出站 %s", t)
			return 1
		}
		st.Final = t
		if !commit(st) {
			return 1
		}
		ok("默认流量去向已设为：%s", outLabel(st.Final))
		return 0
	case "out":
		if len(args) < 2 {
			fail("用法：tsb route out add|ls|test|rm")
			return 1
		}
		switch args[1] {
		case "add":
			if len(args) < 3 {
				fail("请粘贴代理链接或配置")
				return 1
			}
			if err := importOuts(st, strings.Join(args[2:], "\n"), "", false); err != nil {
				fail("%v", err)
				return 1
			}
			return 0
		case "ls", "list":
			printStatus(st)
			return 0
		case "test":
			testAll(st, args[2:])
			return 0
		case "rm", "del":
			if len(args) < 3 {
				fail("请指定要删除的出站名")
				return 1
			}
			if err := delOut(st, args[2]); err != nil {
				fail("%v", err)
				return 1
			}
			return 0
		default:
			fail("未知子命令：out %s", args[1])
			return 1
		}
	case "rule":
		if len(args) < 2 {
			fail("用法：tsb route rule preset|add|ls|rm")
			return 1
		}
		switch args[1] {
		case "ls", "list":
			printStatus(st)
			return 0
		case "preset":
			if len(args) < 4 {
				fail("用法：tsb route rule preset <ai|google|youtube|stream|tiktok|telegram|cn|ads|ipv4|ipv6> <出站|direct|block>")
				return 1
			}
			p := presetByKey(args[2])
			if p == nil {
				fail("没有 %s 这个预设", args[2])
				return 1
			}
			if err := addRule(st, p.items, args[3], p.label); err != nil {
				fail("%v", err)
				return 1
			}
			return 0
		case "add":
			if len(args) < 4 {
				fail("用法：tsb route rule add <规则> <出站|direct|block>")
				return 1
			}
			if err := addRule(st, args[2], args[3], ""); err != nil {
				fail("%v", err)
				return 1
			}
			return 0
		case "rm", "del":
			if len(args) < 3 {
				fail("请指定要删除的规则序号")
				return 1
			}
			n, err := strconv.Atoi(args[2])
			if err != nil || n < 1 || n > len(st.Rules) {
				fail("规则序号超出范围（1-%d）", len(st.Rules))
				return 1
			}
			st.Rules = append(st.Rules[:n-1], st.Rules[n:]...)
			if !commit(st) {
				return 1
			}
			ok("已删除第 %d 条规则", n)
			return 0
		default:
			fail("未知子命令：rule %s", args[1])
			return 1
		}
	default:
		fail("未知分流命令：%s", args[0])
		usageRoute()
		return 1
	}
}
