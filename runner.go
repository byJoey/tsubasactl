package main

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

func runningPID() int {
	b, err := os.ReadFile(pidFile())
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(b)))
	if err != nil || !pidAlive(pid) {
		_ = os.Remove(pidFile())
		return 0
	}
	return pid
}

func tcpReachable(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, 300*time.Millisecond)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func prepareConfig(st *State) (Node, error) {
	n, _ := st.activeNode()
	if n == nil {
		return Node{}, errors.New("还没有任何节点，请先添加 tsubasa:// 链接")
	}
	toml := RenderYamabikoTOML(*n, st.Settings)
	if err := writeFileAtomic(confFile(), []byte(toml), 0600); err != nil {
		return Node{}, fmt.Errorf("写配置失败：%v", err)
	}
	return *n, nil
}

// 后台启动 yamabiko 核心，并实时诊断握手、流模式和本机代理拦截
func startDaemon(st *State) error {
	if err := ensureCore(); err != nil {
		return err
	}
	if pid := runningPID(); pid > 0 {
		info("代理已经在运行（PID %d），先停止旧进程再重启", pid)
		stopPID(pid)
		_ = os.Remove(pidFile())
	}
	node, err := prepareConfig(st)
	if err != nil {
		return err
	}
	if tcpReachable(st.Settings.ListenAddr) {
		return fmt.Errorf("本地端口 %s 已被其他程序占用，请先在设置里换一个端口", st.Settings.ListenAddr)
	}

	if err := os.MkdirAll(dataDir(), 0700); err != nil {
		return err
	}
	lf, err := os.OpenFile(logFile(), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return err
	}

	cmd := exec.Command(coreBinPath(), "-v", "-config", confFile())
	cmd.Stdout = lf
	cmd.Stderr = lf
	detachCmd(cmd)
	if err := cmd.Start(); err != nil {
		lf.Close()
		return fmt.Errorf("启动 yamabiko 失败：%v", err)
	}
	pid := cmd.Process.Pid
	lf.Close()
	_ = writeFileAtomic(pidFile(), []byte(strconv.Itoa(pid)+"\n"), 0600)

	info("正在连接 %s（%s）...", node.Name, node.Server)
	deadline := time.Now().Add(12 * time.Second)
	for time.Now().Before(deadline) {
		if !pidAlive(pid) {
			_ = os.Remove(pidFile())
			return fmt.Errorf("yamabiko 启动后退出，请看下面日志：\n%s", tailLog(20))
		}
		if tcpReachable(st.Settings.ListenAddr) {
			logs := readLogText()
			ok("代理已启动（PID %d），本地监听 %s（SOCKS5 + HTTP）", pid, st.Settings.ListenAddr)
			if strings.Contains(logs, "the exit takes streams") {
				ok("服务端已开启流模式（the exit takes streams），抗丢包加速生效")
			} else if strings.Contains(logs, "PACKET MODE, NOT STREAMS") {
				warn("服务端未开启 streams 模式，速度会大幅下降，请在服务端配置里加 streams = true")
			}
			return nil
		}
		if hint := diagnoseLog(readLogText(), node); hint != "" {
			stopPID(pid)
			_ = os.Remove(pidFile())
			return errors.New(hint)
		}
		time.Sleep(300 * time.Millisecond)
	}

	// 超时还没监听起来，但不一定是进程死掉，可能是握手一直在重试
	logs := readLogText()
	if hint := diagnoseLog(logs, node); hint != "" {
		stopPID(pid)
		_ = os.Remove(pidFile())
		return errors.New(hint)
	}
	stopPID(pid)
	_ = os.Remove(pidFile())
	return fmt.Errorf("12 秒内未能完成握手（服务器 %s 无响应，请检查 VPS 防火墙/云安全组 UDP 端口或密码）：\n%s", node.Server, tailLog(12))
}

func stopDaemon() {
	pid := runningPID()
	if pid == 0 {
		info("代理当前没有运行")
		return
	}
	stopPID(pid)
	_ = os.Remove(pidFile())
	ok("已停止代理（PID %d）", pid)
}

func runForeground(st *State) error {
	if err := ensureCore(); err != nil {
		return err
	}
	if pid := runningPID(); pid > 0 {
		warn("检测到后台已有代理在跑（PID %d），先停止它再前台运行", pid)
		stopPID(pid)
		_ = os.Remove(pidFile())
	}
	node, err := prepareConfig(st)
	if err != nil {
		return err
	}
	if tcpReachable(st.Settings.ListenAddr) {
		return fmt.Errorf("本地端口 %s 已被其他程序占用，请先换一个端口", st.Settings.ListenAddr)
	}
	info("前台启动：%s（%s）→ 本地代理 %s，按 Ctrl+C 停止", node.Name, node.Server, st.Settings.ListenAddr)
	cmd := exec.Command(coreBinPath(), "-v", "-config", confFile())
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Stdin = os.Stdin
	if err := cmd.Start(); err != nil {
		return err
	}
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)
	go func() {
		<-sigCh
		stopPID(cmd.Process.Pid)
	}()
	return cmd.Wait()
}

func readLogText() string {
	b, err := os.ReadFile(logFile())
	if err != nil {
		return ""
	}
	return string(b)
}

func tailLog(n int) string {
	txt := strings.TrimSpace(readLogText())
	if txt == "" {
		return "（暂无日志）"
	}
	lines := strings.Split(txt, "\n")
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return strings.Join(lines, "\n")
}

// 根据 yamabiko 日志里的常见根因直接给人话排错建议
func diagnoseLog(logs string, node Node) string {
	low := strings.ToLower(logs)
	switch {
	case strings.Contains(low, "no route to host"):
		return fmt.Sprintf("发往 %s 的流量被本机网络或现有代理（如 Shadowrocket / Clash / v2rayN 的 TUN）拦截。请在现有代理规则里把 %s 设为直连（DIRECT），开 TUN 时还需把 %s/32 加进路由排除地址（route_exclude_address），或先关闭其他代理后再启动", node.Server, node.Host(), node.Host())
	case strings.Contains(low, "invalid config:"):
		return "配置校验未通过，请看日志：\n" + tailLog(8)
	case strings.Contains(low, "no protocol version in common"):
		return "客户端与服务端协议版本不匹配，请用菜单「更新 yamabiko 核心」把两端升到同一代版本"
	case strings.Contains(low, "address already in use"):
		return "本地代理端口被占用，请换一个本地端口"
	default:
		return ""
	}
}

// ── 纯标准库 SOCKS5 测活与快捷测速（零外部 curl 依赖，三端通用） ──
func dialSocks5(ctx context.Context, proxyAddr, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return nil, fmt.Errorf("无效目标端口 %q", portStr)
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	// 方法协商：无认证
	if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		conn.Close()
		return nil, err
	}
	var rep [2]byte
	if _, err := io.ReadFull(conn, rep[:]); err != nil {
		conn.Close()
		return nil, err
	}
	if rep[0] != 0x05 || rep[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 握手失败：%x", rep)
	}
	// CONNECT 请求：域名类型 0x03，走远端 DNS 解析
	if len(host) > 255 {
		conn.Close()
		return nil, errors.New("目标域名过长")
	}
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(host)))
	req = append(req, host...)
	req = binary.BigEndian.AppendUint16(req, uint16(port))
	if _, err := conn.Write(req); err != nil {
		conn.Close()
		return nil, err
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		conn.Close()
		return nil, err
	}
	if hdr[0] != 0x05 || hdr[1] != 0x00 {
		conn.Close()
		return nil, fmt.Errorf("SOCKS5 连接目标失败（错误码 0x%02x）", hdr[1])
	}
	// 跳过绑定地址与端口
	switch hdr[3] {
	case 0x01:
		_, err = io.CopyN(io.Discard, conn, 4+2)
	case 0x04:
		_, err = io.CopyN(io.Discard, conn, 16+2)
	case 0x03:
		var l [1]byte
		if _, err = io.ReadFull(conn, l[:]); err == nil {
			_, err = io.CopyN(io.Discard, conn, int64(l[0])+2)
		}
	default:
		err = errors.New("未知 SOCKS5 地址类型")
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	_ = conn.SetDeadline(time.Time{})
	return conn, nil
}

func socksHTTPClient(proxyAddr string, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialSocks5(ctx, proxyAddr, addr)
		},
	}
	return &http.Client{Transport: tr, Timeout: timeout}
}

func testProxy(st *State, withSpeed bool) error {
	if !tcpReachable(st.Settings.ListenAddr) {
		return fmt.Errorf("本地代理 %s 未监听，请先启动代理", st.Settings.ListenAddr)
	}
	client := socksHTTPClient(st.Settings.ListenAddr, 12*time.Second)
	t0 := time.Now()
	resp, err := client.Get("https://1.1.1.1/cdn-cgi/trace")
	if err != nil {
		return fmt.Errorf("连通测试失败：%v", err)
	}
	defer resp.Body.Close()
	ttfb := time.Since(t0)
	kv := map[string]string{}
	sc := bufio.NewScanner(io.LimitReader(resp.Body, 8192))
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			kv[k] = v
		}
	}
	ok("代理连通正常！出口 IP：%s   地区：%s (%s)   首包耗时：%d ms",
		kv["ip"], kv["loc"], kv["colo"], ttfb.Milliseconds())

	if !withSpeed {
		return nil
	}
	info("正在下载 10 MB 测速文件...")
	sclient := socksHTTPClient(st.Settings.ListenAddr, 40*time.Second)
	st0 := time.Now()
	sresp, err := sclient.Get("https://speed.cloudflare.com/__down?bytes=10000000")
	if err != nil {
		return fmt.Errorf("测速请求失败：%v", err)
	}
	defer sresp.Body.Close()
	n, err := io.Copy(io.Discard, sresp.Body)
	dur := time.Since(st0)
	if err != nil && n == 0 {
		return fmt.Errorf("测速中断：%v", err)
	}
	mbps := float64(n) * 8 / dur.Seconds() / 1e6
	ok("单线程测速：%.1f Mbps（下载 %.1f MB，耗时 %.1f 秒）", mbps, float64(n)/1e6, dur.Seconds())
	return nil
}

// isUnsafeRemoveDir 防止用户把 TSUBASA_CLI_HOME 设成根目录或主目录导致误删
func isUnsafeRemoveDir(dir string) bool {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return true
	}
	abs = filepath.Clean(abs)
	if abs == filepath.Dir(abs) {
		return true
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if homeAbs, err := filepath.Abs(home); err == nil && abs == filepath.Clean(homeAbs) {
			return true
		}
	}
	return false
}

func currentExePaths() (raw, resolved string) {
	p, err := os.Executable()
	if err != nil {
		return "", ""
	}
	raw = filepath.Clean(p)
	// 只在程序文件本身是符号链接时记录目标，避免 macOS /var -> /private/var 父目录软链重复展示
	if fi, err := os.Lstat(raw); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		if realP, err := filepath.EvalSymlinks(raw); err == nil {
			resolved = filepath.Clean(realP)
		}
	}
	return raw, resolved
}

func uninstallClient(yes bool) (bool, error) {
	dir := dataDir()
	rawExe, realExe := currentExePaths()

	hr()
	info("将停止后台 yamabiko 代理并删除以下内容：")
	info("  数据与核心目录：%s", dir)
	if rawExe != "" {
		info("  客户端程序：%s", rawExe)
		if realExe != "" && realExe != rawExe {
			info("  符号链接目标：%s", realExe)
		}
	}
	if !yes && !confirm("确定彻底卸载 tsb？", false) {
		info("已取消卸载")
		return false, nil
	}

	if pid := runningPID(); pid > 0 {
		stopPID(pid)
		_ = os.Remove(pidFile())
		ok("已停止代理（PID %d）", pid)
	}

	if _, err := os.Stat(dir); err == nil {
		if isUnsafeRemoveDir(dir) {
			return false, fmt.Errorf("拒绝删除高危目录 %s，请检查 TSUBASA_CLI_HOME 设置", dir)
		}
		if err := os.RemoveAll(dir); err != nil {
			return false, fmt.Errorf("删除数据目录失败：%v", err)
		}
		ok("已删除数据与核心目录：%s", dir)
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("检查数据目录失败：%v", err)
	}

	if rawExe != "" {
		if err := removeSelfBinary(rawExe); err != nil && !errors.Is(err, os.ErrNotExist) {
			warn("未能删除 %s：%v", rawExe, err)
			if runtime.GOOS == "windows" {
				info("请手动删除：%s", rawExe)
			} else {
				info("如需删除请手动执行：sudo rm -f %s", strconv.Quote(rawExe))
			}
		} else {
			ok("已删除客户端程序：%s", rawExe)
		}
		if realExe != "" && realExe != rawExe {
			if err := removeSelfBinary(realExe); err != nil && !errors.Is(err, os.ErrNotExist) {
				warn("未能删除 %s：%v", realExe, err)
			} else {
				ok("已删除程序本体：%s", realExe)
			}
		}
	}

	ok("tsb 卸载完成")
	return true, nil
}
