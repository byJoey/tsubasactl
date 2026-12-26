package srvroute

import (
	"archive/tar"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func sbArch() string {
	switch runtime.GOARCH {
	case "arm":
		return "armv7"
	default:
		return runtime.GOARCH
	}
}

func ghLatest(repo string) string {
	c := &http.Client{
		Timeout: 20 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := c.Get("https://github.com/" + repo + "/releases/latest")
	if err != nil {
		return ""
	}
	resp.Body.Close()
	loc := resp.Header.Get("Location")
	if i := strings.LastIndex(loc, "/tag/"); i >= 0 {
		return strings.TrimPrefix(loc[i+5:], "v")
	}
	return ""
}

func sbVersion() string {
	out, err := runOut(sbBin, "version")
	if err != nil {
		return ""
	}
	f := strings.Fields(strings.SplitN(out, "\n", 2)[0])
	if len(f) >= 3 {
		return f[2]
	}
	return ""
}

func ensureSingBox() error {
	if sbVersion() != "" {
		return nil
	}
	if runtime.GOOS != "linux" {
		return errors.New("服务端分流仅支持 Linux 服务器")
	}
	ver := ghLatest("SagerNet/sing-box")
	if ver == "" {
		return errors.New("拿不到 sing-box 最新版本号，请检查服务器能否访问 GitHub")
	}
	u := fmt.Sprintf("https://github.com/SagerNet/sing-box/releases/download/v%s/sing-box-%s-linux-%s-musl.tar.gz", ver, ver, sbArch())
	info("首次启用分流，正在下载独立 sing-box %s (%s)...", ver, sbArch())
	c := &http.Client{Timeout: 5 * time.Minute}
	resp, err := c.Get(u)
	if err != nil || resp.StatusCode != 200 {
		if resp != nil {
			resp.Body.Close()
		}
		return fmt.Errorf("sing-box 下载失败：%s", u)
	}
	defer resp.Body.Close()
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return fmt.Errorf("sing-box 压缩包解不开：%v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	if err := os.MkdirAll(filepath.Dir(sbBin), 0755); err != nil {
		return err
	}
	found := false
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("读取 sing-box 压缩包失败：%v", err)
		}
		if path.Base(h.Name) != "sing-box" || h.Typeflag != tar.TypeReg {
			continue
		}
		f, err := os.OpenFile(sbBin+".new", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, tr)
		f.Close()
		if err != nil {
			_ = os.Remove(sbBin + ".new")
			return fmt.Errorf("sing-box 下载不完整：%v", err)
		}
		found = true
		break
	}
	if !found {
		return errors.New("压缩包里没找到 sing-box")
	}
	if exists(sbBin) {
		_ = os.Rename(sbBin, sbBin+".old")
	}
	if err := os.Rename(sbBin+".new", sbBin); err != nil {
		return err
	}
	if sbVersion() == "" {
		return errors.New("下载的 sing-box 无法运行")
	}
	_ = os.Remove(sbBin + ".old")
	ok("独立 sing-box 已就绪：%s", sbVersion())
	return nil
}

func hasIPv6() bool {
	if _, err := os.Stat("/proc/net/if_inet6"); err != nil {
		return false
	}
	ln, err := net.Listen("tcp6", "[::1]:0")
	if err != nil {
		return false
	}
	ln.Close()
	return true
}

func sbConfig(st *State) map[string]any {
	rPort := st.RedirPort
	if rPort <= 0 {
		rPort = defRedirV4
	}
	inb := []any{
		map[string]any{
			"type":        "redirect",
			"tag":         "tsb-redir-v4",
			"listen":      "127.0.0.1",
			"listen_port": rPort,
		},
	}
	if hasIPv6() {
		inb = append(inb, map[string]any{
			"type":        "redirect",
			"tag":         "tsb-redir-v6",
			"listen":      "::1",
			"listen_port": rPort + 1,
		})
	}
	rules := []any{
		map[string]any{"action": "sniff"},
		map[string]any{"protocol": "bittorrent", "action": "reject"},
	}
	outs := []any{map[string]any{"type": "direct", "tag": "direct"}}
	var eps []any
	for _, o := range st.Outbounds {
		c := cloneMap(o.Config)
		c["tag"] = o.Name
		if o.Endpoint {
			eps = append(eps, c)
		} else {
			outs = append(outs, c)
		}
	}
	if len(st.Outbounds) > 0 && st.TestPort > 0 {
		var users []any
		for _, o := range st.Outbounds {
			u := testUser(o.Name)
			users = append(users, map[string]any{"username": u, "password": st.TestPass})
			rules = append(rules, map[string]any{"inbound": []string{testTag}, "auth_user": []string{u}, "outbound": o.Name})
		}
		inb = append(inb, map[string]any{
			"type":        "mixed",
			"tag":         testTag,
			"listen":      "127.0.0.1",
			"listen_port": st.TestPort,
			"users":       users,
		})
	}
	rules = append(rules, map[string]any{"ip_is_private": true, "action": "reject"})
	rr, sets := routeRules(st)
	route := map[string]any{
		"rules": append(rules, rr...),
		"final": finalOut(st),
	}
	if len(sets) > 0 {
		route["rule_set"] = sets
	}
	cfg := map[string]any{
		"log":       map[string]any{"level": "warn", "timestamp": true},
		"inbounds":  inb,
		"outbounds": outs,
		"route":     route,
	}
	if len(eps) > 0 {
		cfg["endpoints"] = eps
	}
	return cfg
}

func tryConfig(st *State) error {
	if err := ensureSingBox(); err != nil {
		return err
	}
	if err := ensureRuleSets(st); err != nil {
		return fmt.Errorf("规则集下载失败：%v", err)
	}
	cfg := sbConfig(st)
	b, _ := json.MarshalIndent(cfg, "", "  ")
	_ = os.MkdirAll(baseDir, 0700)
	tmp := sbConf + ".try"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	defer os.Remove(tmp)
	if out, err := runOut(sbBin, "check", "-c", tmp); err != nil {
		return fmt.Errorf("sing-box 配置检查不通过：%s", sbErr(out))
	}
	return nil
}

// ── 系统组、systemd 与透明转发防火墙 ────────────────────

func ensureGroup() error {
	if run("getent", "group", tsbGroup) == nil {
		return nil
	}
	if have("groupadd") {
		if out, err := runOut("groupadd", "-r", tsbGroup); err != nil {
			return fmt.Errorf("创建系统组 %s 失败：%s", tsbGroup, strings.TrimSpace(out))
		}
		return nil
	}
	if have("addgroup") {
		if out, err := runOut("addgroup", "-S", tsbGroup); err != nil {
			return fmt.Errorf("创建系统组 %s 失败：%s", tsbGroup, strings.TrimSpace(out))
		}
		return nil
	}
	return fmt.Errorf("找不到 groupadd / addgroup，无法创建系统组 %s", tsbGroup)
}

// 如果老版安装出来的 tsubasa-tun.service 还没加 Group=tsubasa，自动补上并重载
func ensureTsubasaServiceGroup() error {
	if err := ensureGroup(); err != nil {
		return err
	}
	unit := "/etc/systemd/system/" + svcTsubasa + ".service"
	b, err := os.ReadFile(unit)
	if err != nil {
		return nil // 尚未安装服务端或非 systemd
	}
	txt := string(b)
	if strings.Contains(txt, "\nGroup="+tsbGroup+"\n") || strings.Contains(txt, "\nGroup="+tsbGroup+"\r\n") {
		return nil
	}
	if idx := strings.Index(txt, "[Service]\n"); idx >= 0 {
		pos := idx + len("[Service]\n")
		txt = txt[:pos] + "Group=" + tsbGroup + "\n" + txt[pos:]
		if err := writeFileAtomic(unit, []byte(txt), 0644); err != nil {
			return err
		}
		_ = run("systemctl", "daemon-reload")
		if svcActive(svcTsubasa) {
			info("已为 %s.service 补齐分流组标识，正在无缝重启服务端...", svcTsubasa)
			_ = run("systemctl", "reset-failed", svcTsubasa)
			_ = run("systemctl", "restart", svcTsubasa)
		}
	}
	return nil
}

func svcActive(name string) bool {
	return run("systemctl", "is-active", "--quiet", name) == nil
}

func portListening(port int) bool {
	hexPort := fmt.Sprintf(":%04X", port)
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		for _, ln := range strings.Split(string(b), "\n") {
			fs := strings.Fields(ln)
			if len(fs) >= 4 && fs[3] == "0A" && strings.HasSuffix(strings.ToUpper(fs[1]), hexPort) {
				return true
			}
		}
	}
	return false
}

func writeRouteService() error {
	if !have("systemctl") {
		return errors.New("当前系统未检测到 systemd，暂不支持托管 tsubasa-route 服务")
	}
	unit := fmt.Sprintf(`[Unit]
Description=Tsubasa outbound routing (sing-box)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s run -c %s
ExecStartPost=%s server-route fw-up
ExecStopPost=%s server-route fw-down
Restart=on-failure
RestartSec=3
LimitNOFILE=65535

[Install]
WantedBy=multi-user.target
`, sbBin, sbConf, helperBin, helperBin)
	if err := writeFileAtomic("/etc/systemd/system/"+svcRoute+".service", []byte(unit), 0644); err != nil {
		return err
	}
	return run("systemctl", "daemon-reload")
}

func fwDown() {
	for _, bin := range []string{"iptables", "ip6tables"} {
		p, err := exec.LookPath(bin)
		if err != nil {
			continue
		}
		for _, parent := range []string{"OUTPUT", "PREROUTING"} {
			out, err := runOut(p, "-t", "nat", "-S", parent)
			if err != nil {
				continue
			}
			for _, ln := range strings.Split(out, "\n") {
				if strings.HasPrefix(ln, "-A ") && strings.Contains(ln, chainName) {
					args := append([]string{"-t", "nat", "-D"}, strings.Fields(ln)[1:]...)
					_ = run(p, args...)
				}
			}
		}
		_ = run(p, "-t", "nat", "-F", chainName)
		_ = run(p, "-t", "nat", "-X", chainName)
	}
}

func fwUp(st *State) error {
	fwDown()
	if err := ensureGroup(); err != nil {
		return err
	}
	rPort := st.RedirPort
	if rPort <= 0 {
		rPort = defRedirV4
	}
	tunDev := first(st.TunDev, "tsub0")

	ipt, err := exec.LookPath("iptables")
	if err != nil {
		return errors.New("未找到 iptables，无法挂接透明分流规则")
	}
	_ = run(ipt, "-t", "nat", "-N", chainName)
	_ = run(ipt, "-t", "nat", "-F", chainName)
	bypass4 := []string{
		"0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8",
		"169.254.0.0/16", "172.16.0.0/12", "192.168.0.0/16", "224.0.0.0/4", "240.0.0.0/4",
	}
	for _, cidr := range bypass4 {
		if out, err := runOut(ipt, "-t", "nat", "-A", chainName, "-d", cidr, "-j", "RETURN"); err != nil {
			fwDown()
			return fmt.Errorf("写入 IPv4 绕过规则失败：%s", strings.TrimSpace(out))
		}
	}
	if out, err := runOut(ipt, "-t", "nat", "-A", chainName, "-p", "tcp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(rPort)); err != nil {
		fwDown()
		return fmt.Errorf("写入 IPv4 REDIRECT 规则失败：%s", strings.TrimSpace(out))
	}
	if out, err := runOut(ipt, "-t", "nat", "-A", "OUTPUT", "-m", "owner", "--gid-owner", tsbGroup, "-p", "tcp", "-j", chainName); err != nil {
		fwDown()
		return fmt.Errorf("挂接 OUTPUT --gid-owner %s 失败：%s", tsbGroup, strings.TrimSpace(out))
	}
	// 非 streams 的 TUN 报文也走同一套分流链
	_ = run(ipt, "-t", "nat", "-A", "PREROUTING", "-i", tunDev, "-p", "tcp", "-j", chainName)

	// IPv6 透明转发（有 IPv6 且内核支持 ip6tables nat 时启用）
	if hasIPv6() {
		if ip6t, err := exec.LookPath("ip6tables"); err == nil {
			if run(ip6t, "-t", "nat", "-N", chainName) == nil || run(ip6t, "-t", "nat", "-F", chainName) == nil {
				ok6 := true
				for _, cidr := range []string{"::1/128", "fc00::/7", "fe80::/10", "ff00::/8"} {
					if run(ip6t, "-t", "nat", "-A", chainName, "-d", cidr, "-j", "RETURN") != nil {
						ok6 = false
						break
					}
				}
				if ok6 && run(ip6t, "-t", "nat", "-A", chainName, "-p", "tcp", "-j", "REDIRECT", "--to-ports", strconv.Itoa(rPort+1)) == nil &&
					run(ip6t, "-t", "nat", "-A", "OUTPUT", "-m", "owner", "--gid-owner", tsbGroup, "-p", "tcp", "-j", chainName) == nil {
					_ = run(ip6t, "-t", "nat", "-A", "PREROUTING", "-i", tunDev, "-p", "tcp", "-j", chainName)
				} else {
					_ = run(ip6t, "-t", "nat", "-F", chainName)
					_ = run(ip6t, "-t", "nat", "-X", chainName)
				}
			}
		}
	}
	return nil
}

func applyRoute(st *State) error {
	if !st.Enabled {
		fwDown()
		if have("systemctl") {
			_ = run("systemctl", "disable", "--now", svcRoute)
		}
		if err := st.save(); err != nil {
			return err
		}
		return nil
	}
	if len(st.Outbounds) == 0 && len(st.Rules) == 0 {
		return errors.New("还没有添加任何出站或分流规则，先加 WARP 或落地出站再开启")
	}
	if st.TestPort == 0 {
		st.TestPort = 17894
		if c, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", st.TestPort), 150*time.Millisecond); err == nil {
			c.Close()
			st.TestPort = freeLocalPort()
		}
	}
	if err := ensureSingBox(); err != nil {
		return err
	}
	if err := ensureTsubasaServiceGroup(); err != nil {
		return err
	}
	if err := ensureRuleSets(st); err != nil {
		return fmt.Errorf("规则集下载失败：%v", err)
	}
	cfg := sbConfig(st)
	b, _ := json.MarshalIndent(cfg, "", "  ")
	tmp := sbConf + ".check"
	if err := os.WriteFile(tmp, b, 0600); err != nil {
		return err
	}
	if out, err := runOut(sbBin, "check", "-c", tmp); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("sing-box 配置检查不通过，旧配置未改动：%s", sbErr(out))
	}
	if err := os.Rename(tmp, sbConf); err != nil {
		return err
	}
	if err := writeRouteService(); err != nil {
		return err
	}
	if err := st.save(); err != nil {
		return err
	}
	_ = run("systemctl", "reset-failed", svcRoute)
	_ = run("systemctl", "enable", svcRoute)
	if out, err := runOut("systemctl", "restart", svcRoute); err != nil {
		fwDown()
		return fmt.Errorf("启动 %s 失败：%s", svcRoute, strings.TrimSpace(out))
	}
	// 等待 redirect 端口真正监听起来（读内核监听表，不直接 dial redirect 端口避免自回环日志）
	rPort := st.RedirPort
	if rPort <= 0 {
		rPort = defRedirV4
	}
	ready := false
	for i := 0; i < 30; i++ {
		if portListening(rPort) && svcActive(svcRoute) {
			ready = true
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !ready {
		fwDown()
		_ = run("systemctl", "stop", svcRoute)
		out, _ := runOut("journalctl", "-u", svcRoute, "-n", "20", "--no-pager")
		return fmt.Errorf("分流引擎端口 %d 未起来，已自动关闭转发规则：\n%s", rPort, strings.TrimSpace(out))
	}
	cleanRuleSets(st)
	return nil
}

func uninstallAll() {
	st := loadState()
	for _, o := range st.Outbounds {
		if o.Warp != nil {
			warpUnregister(o)
		}
	}
	fwDown()
	if have("systemctl") {
		_ = run("systemctl", "disable", "--now", svcRoute)
		_ = os.Remove("/etc/systemd/system/" + svcRoute + ".service")
		_ = run("systemctl", "daemon-reload")
	}
	_ = os.Remove(sbConf)
	_ = os.Remove(statePath)
	_ = os.RemoveAll(rulesDir)
	_ = os.Remove(sbBin)
	_ = os.Remove(sbBin + ".old")
}

func statusLineStr(st *State) string {
	if st.Enabled && svcActive(svcRoute) {
		return fmt.Sprintf("开启（%d 出站 / %d 规则 / 其他→%s）", len(st.Outbounds), len(st.Rules), outLabel(finalOut(st)))
	}
	if st.Enabled && !svcActive(svcRoute) {
		return "异常（配置为开启，但 tsubasa-route 未运行）"
	}
	if len(st.Outbounds) > 0 || len(st.Rules) > 0 {
		return fmt.Sprintf("关闭（已保存 %d 出站 / %d 规则，可随时一键开启）", len(st.Outbounds), len(st.Rules))
	}
	return "关闭（未配置，零额外开销）"
}
