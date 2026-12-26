package main

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/byJoey/tsubasactl/srvroute"
)

var version = "dev"

func usage() {
	fmt.Printf(`tsb %s：小白友好的 Tsubasa 跨平台命令行客户端（调用官方 yamabiko 核心）
用法：
  tsb                          打开交互管理菜单
  tsb add <链接或订阅URL>       添加 tsubasa:// 节点或导入订阅
  tsb list                     查看已保存的节点
  tsb use <节点名>              切换默认节点
  tsb rm <节点名>               删除节点
  tsb start [节点名]            后台启动代理并检查握手与流模式
  tsb run [节点名]              前台运行并实时看日志（Ctrl+C 停止）
  tsb stop                     停止后台代理
  tsb restart                  重启后台代理
  tsb status                   查看当前状态
  tsb test [--speed]           测出口 IP 与延迟（加 --speed 顺带跑 10MB 测速）
  tsb setup                    一键配置第三方客户端（sing-box / Clash / v2rayN）
  tsb setup <客户端> new [路径]     路径 1：零配置生成完整可用配置
  tsb setup <客户端> patch [路径]   路径 2：备份并无损修改已有配置
  tsb guide                    打印 v2rayN / Clash Verge 分流与防回环配置
  tsb log                      查看最近运行日志
  tsb update                   更新官方 yamabiko 核心
  tsb uninstall [-y]           彻底卸载客户端、核心与配置
  tsb version                  显示版本

环境变量：
  TSUBASA_CLI_HOME             自定义数据与核心存放目录（默认 ~/.tsubasa-cli）
`, version)
}

func statusLine(st *State) {
	ver := coreVersion()
	if ver == "" {
		ver = "未下载（启动时自动下载）"
	}
	pid := runningPID()
	stateStr := "未运行"
	if pid > 0 {
		if tcpReachable(st.Settings.ListenAddr) {
			stateStr = fmt.Sprintf("运行中 (PID %d，监听 %s)", pid, st.Settings.ListenAddr)
		} else {
			stateStr = fmt.Sprintf("连接中 (PID %d)", pid)
		}
	}
	fmt.Printf("  yamabiko 核心: %s\n", ver)
	fmt.Printf("  运行状态: %s\n", stateStr)
	if n, _ := st.activeNode(); n != nil {
		fmt.Printf("  当前节点: %s  (%s)\n", n.Name, n.Summary())
	} else {
		fmt.Printf("  当前节点: 未添加\n")
	}
	fecStr := "开"
	if !st.Settings.FEC {
		fecStr = "关"
	}
	hopStr := st.Settings.Hop
	if hopStr == "" {
		hopStr = "关"
	}
	fmt.Printf("  代理端口: %s   并发路径: %d   定时换端口: %s   FEC: %s\n",
		st.Settings.ListenAddr, st.Settings.Paths, hopStr, fecStr)
}

func addInput(st *State, raw string) error {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return fmt.Errorf("输入为空")
	}
	var nodes []Node
	var err error
	if strings.HasPrefix(raw, "http://") || strings.HasPrefix(raw, "https://") {
		info("正在拉取订阅...")
		nodes, err = FetchSubscription(raw)
	} else {
		nodes, err = ParseLinks(raw)
	}
	if err != nil {
		return err
	}
	for _, n := range nodes {
		st.upsertNode(n)
		ok("已保存节点：%s  %s", n.Name, n.Summary())
	}
	if len(nodes) == 1 {
		st.Active = nodes[0].Name
	}
	return st.save()
}

func menuAddNode(st *State) {
	hr()
	info("直接粘贴 tsubasa:// 分享链接，或者 https:// 订阅地址（回车取消）")
	raw := ask("链接或订阅", "")
	if raw == "" {
		return
	}
	wasEmpty := len(st.Nodes) == 0
	if err := addInput(st, raw); err != nil {
		fail("添加失败：%v", err)
		return
	}
	if wasEmpty || confirm("现在就启动或重启代理使用这个节点？", true) {
		if err := startDaemon(st); err != nil {
			fail("%v", err)
		} else {
			printGuide(st)
		}
	}
}

func menuManageNodes(st *State) {
	if len(st.Nodes) == 0 {
		warn("还没有节点，先选 1 添加一个")
		return
	}
	hr()
	var items []string
	for _, n := range st.Nodes {
		mark := "  "
		if n.Name == st.Active {
			mark = "* "
		}
		items = append(items, fmt.Sprintf("%s%s  (%s)", mark, n.Name, n.Summary()))
	}
	idx := choose(items, 1)
	if idx < 0 {
		return
	}
	chosen := st.Nodes[idx]
	act := choose([]string{"切换到这个节点", "删除这个节点"}, 1)
	switch act {
	case 0:
		st.Active = chosen.Name
		if err := st.save(); err != nil {
			fail("保存失败：%v", err)
			return
		}
		ok("已切换默认节点为：%s", chosen.Name)
		if runningPID() > 0 {
			if err := startDaemon(st); err != nil {
				fail("%v", err)
			}
		}
	case 1:
		if !confirm("确定删除节点 "+chosen.Name+"？", false) {
			return
		}
		st.Nodes = append(st.Nodes[:idx], st.Nodes[idx+1:]...)
		if st.Active == chosen.Name {
			st.Active = ""
			if len(st.Nodes) > 0 {
				st.Active = st.Nodes[0].Name
			}
		}
		_ = st.save()
		ok("已删除节点：%s", chosen.Name)
		if len(st.Nodes) == 0 && runningPID() > 0 {
			stopDaemon()
		}
	}
}

func menuSettings(st *State) {
	for {
		hr()
		info("当前设置：监听 %s  |  paths=%d  |  hop=%s  |  FEC=%v",
			st.Settings.ListenAddr, st.Settings.Paths, st.Settings.Hop, st.Settings.FEC)
		i := choose([]string{
			"修改本地代理端口（默认 127.0.0.1:1080）",
			"修改并发路径数 paths（默认 1 省流量，312.25+ 晚高峰冲下载可设 2-4）",
			"修改定期换源端口间隔 hop（默认 10m，填 0 关闭）",
			"开关 FEC 前向纠错（默认开）",
		}, 1)
		switch i {
		case -1:
			return
		case 0:
			_, oldPortStr, _ := net.SplitHostPort(st.Settings.ListenAddr)
			oldPort, _ := strconv.Atoi(oldPortStr)
			if oldPort <= 0 {
				oldPort = 1080
			}
			p := askInt("本地代理监听端口", oldPort, 1, 65535)
			lan := confirm("允许局域网其他设备连接（0.0.0.0）？默认仅本机", false)
			host := "127.0.0.1"
			if lan {
				host = "0.0.0.0"
			}
			st.Settings.ListenAddr = net.JoinHostPort(host, strconv.Itoa(p))
		case 1:
			st.Settings.Paths = askInt("并发路径数 paths", st.Settings.Paths, 1, 16)
		case 2:
			v := ask("定期换源端口间隔（例如 10m、30m，填 0 关闭）", st.Settings.Hop)
			if v == "0" || strings.EqualFold(v, "off") {
				st.Settings.Hop = ""
			} else {
				st.Settings.Hop = v
			}
		case 3:
			st.Settings.FEC = !st.Settings.FEC
		}
		if err := st.save(); err != nil {
			fail("保存失败：%v", err)
			continue
		}
		ok("设置已保存")
		if runningPID() > 0 && confirm("现在重启代理让新设置生效？", true) {
			if err := startDaemon(st); err != nil {
				fail("%v", err)
			}
		}
	}
}

func printGuide(st *State) {
	host, port, err := net.SplitHostPort(st.Settings.ListenAddr)
	if err != nil {
		host, port = "127.0.0.1", "1080"
	}
	if host == "0.0.0.0" || host == "" {
		host = "127.0.0.1"
	}
	srvIP := "<你的Tsubasa服务器IP>"
	nodeLabel := "Tsubasa"
	if n, _ := st.activeNode(); n != nil {
		srvIP = n.Host()
		nodeLabel = n.Name
	}
	hr()
	fmt.Printf(`接进 v2rayN（推荐做分流；跑满速优先用系统代理）：
  1. 顶部「设置 → 路由设置」里编辑当前规则集，新增一条并拖到最顶部：
     出站标签选 direct，IP 填 %s   （防止回环）
  2. 如果开启了「启用 Tun」，务必在「设置 → Tun 模式设置」里补两项，否则高频 UDP 会绕进虚拟网卡，把速度卡在 300M 左右并拉高 CPU 和丢包：
     - 路由排除地址（route_exclude_address）添加：%s/32
     - 协议栈（stack）选 system，不要用 gvisor
  3. 顶部「服务器 → 添加 Socks 服务器」：
     别名：%s    地址：%s    端口：%s    用户名密码留空
  4. 选中该节点，路由保持「绕过大陆」或规则模式，启用系统代理或 Tun。

接进 Clash Verge / mihomo（配置片段）：
  tun:
    enable: true
    stack: system
    route-exclude-address:
      - %s/32
  proxies:
    - name: %s
      type: socks5
      server: %s
      port: %s
      udp: true
  rules:
    - IP-CIDR,%s/32,DIRECT,no-resolve

客户端数据目录：%s
`, srvIP, srvIP, nodeLabel, host, port, srvIP, strconv.Quote(nodeLabel), host, port, srvIP, dataDir())
	hr()
}

func menu(st *State) {
	for {
		fmt.Println()
		fmt.Printf("═══════════════ tsb %s ═══════════════\n", version)
		statusLine(st)
		fmt.Print(`────────────────────────────────────────────
  1. 添加节点（粘贴 tsubasa:// 链接或订阅）
  2. 切换 / 删除节点
  3. 启动代理（后台运行）
  4. 停止 / 重启代理
  5. 测出口与下载测速
  6. 一键配置第三方客户端（sing-box / Clash / v2rayN）
  7. 查看接入文字指引
  8. 修改设置（端口 / 路径数 / hop / FEC）
  9. 查看运行日志
 10. 更新官方 yamabiko 核心
 11. 卸载客户端（清理核心与配置）
  0. 退出
`)
		switch ask("请选择", "") {
		case "1":
			menuAddNode(st)
		case "2":
			menuManageNodes(st)
		case "3":
			if err := startDaemon(st); err != nil {
				fail("%v", err)
			}
		case "4":
			i := choose([]string{"重启代理", "停止代理", "前台运行（实时看日志，Ctrl+C 停止）"}, 1)
			switch i {
			case 0:
				if err := startDaemon(st); err != nil {
					fail("%v", err)
				}
			case 1:
				stopDaemon()
			case 2:
				if err := runForeground(st); err != nil {
					warn("前台运行结束：%v", err)
				}
			}
		case "5":
			withSpeed := confirm("顺带跑一次 10 MB 单线程下载测速？", false)
			if err := testProxy(st, withSpeed); err != nil {
				fail("%v", err)
			}
		case "6":
			menuSetupThirdParty(st)
		case "7":
			printGuide(st)
		case "8":
			menuSettings(st)
			continue
		case "9":
			hr()
			fmt.Println(tailLog(40))
			hr()
		case "10":
			cur := coreVersion()
			latest := ghLatest(yamabikoRepo)
			if latest == "" {
				fail("拿不到最新版本号，请检查网络")
			} else if cur == latest && !confirm("yamabiko 已经是最新 "+cur+"，还要重装？", false) {
				// skip
			} else {
				wasUp := runningPID() > 0
				if wasUp {
					stopDaemon()
				}
				if err := installCore(latest); err != nil {
					fail("%v", err)
				} else if wasUp {
					if err := startDaemon(st); err != nil {
						fail("重启失败：%v", err)
					}
				}
			}
		case "11":
			done, err := uninstallClient(false)
			if err != nil {
				fail("卸载失败：%v", err)
			} else if done {
				return
			}
		case "0", "q":
			return
		default:
			continue
		}
		pause()
	}
}

func selectByName(st *State, name string) error {
	for _, n := range st.Nodes {
		if n.Name == name {
			st.Active = n.Name
			return st.save()
		}
	}
	return fmt.Errorf("找不到名为 %q 的节点", name)
}

func main() {
	args := os.Args[1:]
	if len(args) > 0 {
		switch args[0] {
		case "server-route":
			os.Exit(srvroute.Main(args[1:]))
		case "-h", "--help", "help":
			usage()
			return
		case "-v", "--version", "version":
			fmt.Println("tsb", version)
			return
		}
	}

	st := loadState()
	if len(args) == 0 {
		menu(st)
		return
	}

	switch args[0] {
	case "add":
		if len(args) < 2 {
			fail("用法：tsb add '<tsubasa://链接或订阅URL>'")
			os.Exit(1)
		}
		if err := addInput(st, strings.Join(args[1:], "\n")); err != nil {
			fail("%v", err)
			os.Exit(1)
		}
	case "list", "ls":
		if len(st.Nodes) == 0 {
			info("还没有任何节点")
			return
		}
		for _, n := range st.Nodes {
			mark := "  "
			if n.Name == st.Active {
				mark = "* "
			}
			fmt.Printf("%s%-24s %s\n", mark, n.Name, n.Summary())
		}
	case "use":
		if len(args) < 2 {
			fail("用法：tsb use <节点名>")
			os.Exit(1)
		}
		if err := selectByName(st, args[1]); err != nil {
			fail("%v", err)
			os.Exit(1)
		}
		ok("默认节点已切换为：%s", args[1])
	case "rm", "remove":
		if len(args) < 2 {
			fail("用法：tsb rm <节点名>")
			os.Exit(1)
		}
		found := false
		for i, n := range st.Nodes {
			if n.Name == args[1] {
				st.Nodes = append(st.Nodes[:i], st.Nodes[i+1:]...)
				found = true
				break
			}
		}
		if !found {
			fail("找不到节点 %q", args[1])
			os.Exit(1)
		}
		if st.Active == args[1] {
			st.Active = ""
			if len(st.Nodes) > 0 {
				st.Active = st.Nodes[0].Name
			}
		}
		_ = st.save()
		ok("已删除节点：%s", args[1])
	case "start", "restart":
		if len(args) >= 2 {
			if err := selectByName(st, args[1]); err != nil {
				fail("%v", err)
				os.Exit(1)
			}
		}
		if err := startDaemon(st); err != nil {
			fail("%v", err)
			os.Exit(1)
		}
	case "run":
		if len(args) >= 2 {
			if err := selectByName(st, args[1]); err != nil {
				fail("%v", err)
				os.Exit(1)
			}
		}
		if err := runForeground(st); err != nil {
			fail("%v", err)
			os.Exit(1)
		}
	case "stop":
		stopDaemon()
	case "status":
		statusLine(st)
	case "test":
		withSpeed := len(args) >= 2 && (args[1] == "--speed" || args[1] == "-s")
		if err := testProxy(st, withSpeed); err != nil {
			fail("%v", err)
			os.Exit(1)
		}
	case "setup":
		if err := runSetupCLI(st, args[1:]); err != nil {
			fail("%v", err)
			os.Exit(1)
		}
	case "guide":
		printGuide(st)
	case "log":
		fmt.Println(tailLog(60))
	case "update":
		wasUp := runningPID() > 0
		if wasUp {
			stopDaemon()
		}
		if err := installCore(""); err != nil {
			fail("%v", err)
			os.Exit(1)
		}
		if wasUp {
			if err := startDaemon(st); err != nil {
				fail("重启失败：%v", err)
				os.Exit(1)
			}
		}
	case "uninstall":
		yes := len(args) >= 2 && (args[1] == "-y" || args[1] == "--yes")
		if _, err := uninstallClient(yes); err != nil {
			fail("卸载失败：%v", err)
			os.Exit(1)
		}
	default:
		usage()
		os.Exit(1)
	}
}
