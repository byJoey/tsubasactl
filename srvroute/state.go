package srvroute

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

const (
	baseDir    = "/etc/tsubasa"
	statePath  = "/etc/tsubasa/route-state.json"
	sbConf     = "/etc/tsubasa/route-sb.json"
	rulesDir   = "/etc/tsubasa/rules"
	sbBin      = "/usr/local/libexec/tsubasa-sb"
	helperBin  = "/usr/local/libexec/tsubasa-route"
	svcRoute   = "tsubasa-route"
	svcTsubasa = "tsubasa-tun"
	tsbGroup   = "tsubasa"
	testTag    = "tsb-test"
	chainName  = "TSUBASA_ROUTE"
	defRedirV4 = 17892
	defRedirV6 = 17893
)

type WarpAcct struct {
	ID      string `json:"id"`
	Token   string `json:"token"`
	Type    string `json:"type,omitempty"`
	License string `json:"license,omitempty"`
	Peer4   string `json:"peer4,omitempty"`
	Peer6   string `json:"peer6,omitempty"`
}

type Outbound struct {
	Name     string         `json:"name"`
	Kind     string         `json:"kind"`
	Server   string         `json:"server,omitempty"`
	Endpoint bool           `json:"endpoint,omitempty"`
	Config   map[string]any `json:"config"`
	Warp     *WarpAcct      `json:"warp,omitempty"`
}

type Rule struct {
	Label string   `json:"label,omitempty"`
	Items []string `json:"items"`
	Out   string   `json:"out"`
}

type State struct {
	Enabled   bool        `json:"enabled"`
	RedirPort int         `json:"redir_port,omitempty"`
	TestPort  int         `json:"test_port,omitempty"`
	TestPass  string      `json:"test_pass,omitempty"`
	TunDev    string      `json:"tun_dev,omitempty"`
	IP4       string      `json:"ip4,omitempty"`
	IP6       string      `json:"ip6,omitempty"`
	Outbounds []*Outbound `json:"outbounds,omitempty"`
	Rules     []*Rule     `json:"rules,omitempty"`
	Final     string      `json:"final,omitempty"`
}

func loadState() *State {
	st := &State{
		RedirPort: defRedirV4,
		TunDev:    "tsub0",
		Final:     "direct",
	}
	b, err := os.ReadFile(statePath)
	if err == nil {
		if err := json.Unmarshal(b, st); err != nil {
			warn("分流配置读取失败，按默认初始化：%v", err)
		}
	}
	if st.RedirPort <= 0 {
		st.RedirPort = defRedirV4
	}
	if st.TunDev == "" {
		st.TunDev = "tsub0"
	}
	if st.Final == "" {
		st.Final = "direct"
	}
	if st.TestPass == "" {
		st.TestPass = randLabel(12)
	}
	return st
}

func (st *State) save() error {
	b, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(statePath, b, 0600)
}

func writeFileAtomic(path string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

func hostPort(h string, p int) string {
	return net.JoinHostPort(h, strconv.Itoa(p))
}

func randLabel(n int) string {
	b := make([]byte, (n+1)/2)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)[:n]
}

func have(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	return cmd.Run()
}

func runOut(name string, args ...string) (string, error) {
	cmd := exec.Command(name, args...)
	b, err := cmd.CombinedOutput()
	return string(b), err
}

// ── 终端交互输出 ─────────────────────────────────────

var stdinReader *bufio.Reader

func reader() *bufio.Reader {
	if stdinReader == nil {
		stdinReader = bufio.NewReader(os.Stdin)
	}
	return stdinReader
}

func hr() {
	fmt.Fprintln(os.Stderr, "────────────────────────────────────────────")
}

func info(f string, a ...any) { fmt.Fprintf(os.Stderr, "  [信息] "+f+"\n", a...) }
func ok(f string, a ...any)   { fmt.Fprintf(os.Stderr, "  [完成] "+f+"\n", a...) }
func warn(f string, a ...any) { fmt.Fprintf(os.Stderr, "  [提示] "+f+"\n", a...) }
func fail(f string, a ...any) { fmt.Fprintf(os.Stderr, "  [失败] "+f+"\n", a...) }

func ask(prompt, def string) string {
	if def != "" {
		fmt.Fprintf(os.Stderr, "%s [%s]: ", prompt, def)
	} else {
		fmt.Fprintf(os.Stderr, "%s: ", prompt)
	}
	line, err := reader().ReadString('\n')
	if err != nil && err != io.EOF {
		return def
	}
	v := strings.TrimSpace(line)
	if v == "" {
		return def
	}
	return v
}

func askPaste(prompt string) string {
	fmt.Fprintf(os.Stderr, "%s（支持多行粘贴，输完空行回车结束）:\n", prompt)
	var lines []string
	for {
		line, err := reader().ReadString('\n')
		trimmed := strings.TrimRight(line, "\r\n")
		if strings.TrimSpace(trimmed) == "" {
			if len(lines) > 0 || err == io.EOF {
				break
			}
			break
		}
		lines = append(lines, trimmed)
		if err == io.EOF {
			break
		}
	}
	return strings.TrimSpace(strings.Join(lines, "\n"))
}

func confirm(prompt string, def bool) bool {
	hint := "y/N"
	if def {
		hint = "Y/n"
	}
	for {
		fmt.Fprintf(os.Stderr, "%s [%s]: ", prompt, hint)
		line, err := reader().ReadString('\n')
		if err != nil && err != io.EOF {
			return def
		}
		v := strings.ToLower(strings.TrimSpace(line))
		switch v {
		case "":
			return def
		case "y", "yes":
			return true
		case "n", "no":
			return false
		}
	}
}

func choose(items []string, def int) int {
	for i, it := range items {
		fmt.Fprintf(os.Stderr, "  %d. %s\n", i+1, it)
	}
	fmt.Fprintln(os.Stderr, "  0. 返回")
	for {
		v := ask("请选择", strconv.Itoa(def))
		if v == "0" || strings.EqualFold(v, "q") {
			return -1
		}
		n, err := strconv.Atoi(v)
		if err == nil && n >= 1 && n <= len(items) {
			return n - 1
		}
		warn("请输入 0 到 %d 之间的数字", len(items))
	}
}
