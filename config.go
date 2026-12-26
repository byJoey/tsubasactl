package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Node struct {
	Name       string   `json:"name"`
	Server     string   `json:"server"` // host:port
	Also       []string `json:"also,omitempty"`
	Password   string   `json:"password"`
	Transport  string   `json:"transport,omitempty"`   // udp / tcp / faketcp / faketcp-auto
	Obfs       bool     `json:"obfs,omitempty"`
	ObfsPrefix string   `json:"obfs_prefix,omitempty"` // tls / none
	Look       string   `json:"look,omitempty"`        // "" / quic / tls
	SNI        string   `json:"sni,omitempty"`
	Via        string   `json:"via,omitempty"`
}

type Settings struct {
	ListenAddr string `json:"listen_addr"` // 默认 127.0.0.1:1080
	Paths      int    `json:"paths"`       // 默认 1
	Hop        string `json:"hop"`         // 默认 10m，空表示关闭
	FEC        bool   `json:"fec"`         // 默认 true
}

type State struct {
	Active   string   `json:"active,omitempty"`
	Nodes    []Node   `json:"nodes,omitempty"`
	Settings Settings `json:"settings"`
}

func defaultSettings() Settings {
	return Settings{
		ListenAddr: "127.0.0.1:1080",
		Paths:      1,
		Hop:        "10m",
		FEC:        true,
	}
}

func dataDir() string {
	if v := strings.TrimSpace(os.Getenv("TSUBASA_CLI_HOME")); v != "" {
		return v
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ".tsubasa-cli"
	}
	return filepath.Join(home, ".tsubasa-cli")
}

func stateFile() string { return filepath.Join(dataDir(), "state.json") }
func confFile() string  { return filepath.Join(dataDir(), "yamabiko.toml") }
func pidFile() string   { return filepath.Join(dataDir(), "yamabiko.pid") }
func logFile() string   { return filepath.Join(dataDir(), "yamabiko.log") }

func loadState() *State {
	st := &State{Settings: defaultSettings()}
	b, err := os.ReadFile(stateFile())
	if err != nil {
		return st
	}
	if err := json.Unmarshal(b, st); err != nil {
		warn("配置文件损坏，已按默认初始化：%v", err)
		return &State{Settings: defaultSettings()}
	}
	if st.Settings.ListenAddr == "" {
		st.Settings.ListenAddr = "127.0.0.1:1080"
	}
	if st.Settings.Paths <= 0 {
		st.Settings.Paths = 1
	}
	return st
}

func (s *State) save() error {
	if err := os.MkdirAll(dataDir(), 0700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(stateFile(), b, 0600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func (s *State) activeNode() (*Node, int) {
	if len(s.Nodes) == 0 {
		return nil, -1
	}
	for i := range s.Nodes {
		if s.Nodes[i].Name == s.Active {
			return &s.Nodes[i], i
		}
	}
	s.Active = s.Nodes[0].Name
	return &s.Nodes[0], 0
}

func (s *State) upsertNode(n Node) {
	n.Name = strings.TrimSpace(n.Name)
	if n.Name == "" {
		n.Name = n.Server
	}
	for i := range s.Nodes {
		if s.Nodes[i].Name == n.Name {
			s.Nodes[i] = n
			if s.Active == "" {
				s.Active = n.Name
			}
			return
		}
	}
	s.Nodes = append(s.Nodes, n)
	if s.Active == "" {
		s.Active = n.Name
	}
}

func (n Node) Host() string {
	h, _, err := net.SplitHostPort(n.Server)
	if err != nil {
		return n.Server
	}
	return h
}

func (n Node) Summary() string {
	mode := "直连无混淆"
	switch {
	case n.Look == "quic":
		mode = "quic 偷站 (" + n.SNI + ")"
	case n.Look == "tls":
		mode = "tls 偷站 (" + n.SNI + ")"
	case n.Obfs:
		p := n.ObfsPrefix
		if p == "" {
			p = "tls"
		}
		mode = "obfs=" + p
	}
	tp := n.Transport
	if tp == "" {
		tp = "udp"
	}
	return fmt.Sprintf("%s  [%s | %s]", n.Server, tp, mode)
}

// ParseURI 解析 tsubasa:// 分享链接，校验规则与官方 yamabiko 保持一致
func ParseURI(raw string) (Node, error) {
	s := strings.TrimSpace(raw)
	u, err := url.Parse(s)
	if err != nil {
		return Node{}, fmt.Errorf("链接格式不对：%v", err)
	}
	if u.Scheme != "tsubasa" {
		return Node{}, fmt.Errorf("不是 tsubasa:// 链接")
	}
	if u.Host == "" {
		return Node{}, errors.New("链接里缺少服务器地址")
	}
	host, portStr, err := net.SplitHostPort(u.Host)
	if err != nil || host == "" {
		return Node{}, errors.New("服务器地址必须是 主机:端口 格式")
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return Node{}, fmt.Errorf("端口不对：%q", portStr)
	}
	pw := ""
	if u.User != nil {
		pw = u.User.Username()
		if suffix, ok := u.User.Password(); ok {
			pw += ":" + suffix
		}
	}
	if pw == "" {
		return Node{}, errors.New("链接里缺少密码")
	}
	q := u.Query()
	tp := strings.ToLower(strings.TrimSpace(q.Get("transport")))
	if tp == "" {
		tp = "udp"
	}
	switch tp {
	case "udp", "tcp", "faketcp", "faketcp-auto":
	default:
		return Node{}, fmt.Errorf("不支持的传输方式 %q", tp)
	}
	obfsPrefix := strings.ToLower(strings.TrimSpace(q.Get("obfs")))
	switch obfsPrefix {
	case "", "none", "tls":
	default:
		return Node{}, fmt.Errorf("不支持的 obfs 参数 %q", obfsPrefix)
	}
	obfsOn := obfsPrefix != "" && obfsPrefix != "none"
	look := strings.ToLower(strings.TrimSpace(q.Get("look")))
	sni := strings.TrimSpace(q.Get("sni"))
	via := strings.TrimSpace(q.Get("via"))

	switch look {
	case "":
	case "quic":
		if sni == "" {
			return Node{}, errors.New("look=quic 缺少 sni 参数")
		}
		if tp != "udp" && tp != "faketcp-auto" {
			return Node{}, fmt.Errorf("look=quic 不能搭配 transport=%s", tp)
		}
		if obfsOn {
			return Node{}, errors.New("look=quic 与 obfs 不能同时设置")
		}
	case "tls":
		if sni == "" {
			return Node{}, errors.New("look=tls 缺少 sni 参数")
		}
		if tp != "tcp" && tp != "faketcp" {
			return Node{}, fmt.Errorf("look=tls 不能搭配 transport=%s", tp)
		}
		if obfsOn {
			return Node{}, errors.New("look=tls 与 obfs 不能同时设置")
		}
	default:
		return Node{}, fmt.Errorf("不支持的 look 参数 %q", look)
	}
	if via != "" {
		return Node{}, errors.New("本地代理模式暂不支持经由中继链 (via=) 的节点")
	}

	name := strings.TrimSpace(u.Fragment)
	if name == "" {
		name = u.Host
	}
	var also []string
	for _, a := range q["also"] {
		for _, part := range strings.Split(a, ",") {
			if part = strings.TrimSpace(part); part != "" {
				also = append(also, part)
			}
		}
	}
	return Node{
		Name:       name,
		Server:     u.Host,
		Also:       also,
		Password:   pw,
		Transport:  tp,
		Obfs:       obfsOn,
		ObfsPrefix: obfsPrefix,
		Look:       look,
		SNI:        sni,
		Via:        via,
	}, nil
}

// ParseLinks 从多行文本或 base64 订阅内容里提取全部 tsubasa:// 节点
func ParseLinks(body string) ([]Node, error) {
	text := strings.TrimSpace(body)
	if dec, ok := tryBase64(text); ok {
		text = dec
	}
	var nodes []Node
	var firstErr error
	for _, line := range strings.FieldsFunc(text, func(r rune) bool { return r == '\n' || r == '\r' }) {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "tsubasa://") {
			continue
		}
		n, err := ParseURI(line)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		nodes = append(nodes, n)
	}
	if len(nodes) == 0 {
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, errors.New("没有找到有效的 tsubasa:// 链接")
	}
	return nodes, nil
}

func tryBase64(text string) (string, bool) {
	compact := strings.Join(strings.Fields(text), "")
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(compact); err == nil && strings.Contains(string(b), "tsubasa://") {
			return string(b), true
		}
	}
	return "", false
}

func FetchSubscription(subURL string) ([]Node, error) {
	c := &http.Client{Timeout: 15 * time.Second}
	req, err := http.NewRequest(http.MethodGet, subURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "yamabiko")
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("订阅返回 HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	return ParseLinks(string(b))
}

// RenderYamabikoTOML 把选中的 tsubasa:// 节点自动转成官方 yamabiko 支持的 socks-listen 配置文件
func RenderYamabikoTOML(n Node, cfg Settings) string {
	var b strings.Builder
	exitLabel := sanitizeExitName(n.Name)
	fmt.Fprintf(&b, "password     = %s\n", strconv.Quote(n.Password))
	fmt.Fprintf(&b, "exits        = [%s]\n", strconv.Quote(exitLabel+"="+n.Server))
	fmt.Fprintf(&b, "socks-listen = %s\n", strconv.Quote(cfg.ListenAddr))
	tp := n.Transport
	if tp == "" {
		tp = "udp"
	}
	if tp != "udp" {
		fmt.Fprintf(&b, "transport    = %s\n", strconv.Quote(tp))
	}
	// 312.25 起 udp、faketcp、faketcp-auto 均支持 paths；hop 仅在 udp 下写入
	if tp == "udp" || tp == "faketcp" || tp == "faketcp-auto" {
		paths := cfg.Paths
		if paths < 1 {
			paths = 1
		}
		if paths > 16 {
			paths = 16
		}
		fmt.Fprintf(&b, "paths        = %d\n", paths)
		if tp == "udp" && strings.TrimSpace(cfg.Hop) != "" {
			fmt.Fprintf(&b, "hop          = %s\n", strconv.Quote(strings.TrimSpace(cfg.Hop)))
		}
	}
	if n.Look != "" {
		fmt.Fprintf(&b, "look         = %s\n", strconv.Quote(n.Look))
		fmt.Fprintf(&b, "look-name    = %s\n", strconv.Quote(n.SNI))
	}
	b.WriteString("\n[fec]\n")
	if cfg.FEC {
		b.WriteString("enabled = true\n")
	} else {
		b.WriteString("enabled = false\n")
	}
	if n.Obfs && n.Look == "" {
		p := n.ObfsPrefix
		if p == "" {
			p = "tls"
		}
		b.WriteString("\n[obfs]\n")
		b.WriteString("enabled = true\n")
		fmt.Fprintf(&b, "prefix  = %s\n", strconv.Quote(p))
	}
	return b.String()
}

// exits 条目格式为 "标签=host:port"，标签里不能带等号或空白
func sanitizeExitName(name string) string {
	var b strings.Builder
	for _, r := range name {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "node"
	}
	return b.String()
}
