package main

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseURIAndRenderTOML(t *testing.T) {
	// 1. look=quic 偷站节点
	n, err := ParseURI("tsubasa://secret123@23.238.13.36:26800?look=quic&sni=www.bing.com#dedirock-Tsubasa")
	if err != nil {
		t.Fatalf("解析 quic 节点失败：%v", err)
	}
	if n.Name != "dedirock-Tsubasa" || n.Server != "23.238.13.36:26800" || n.Look != "quic" || n.SNI != "www.bing.com" || n.Obfs {
		t.Fatalf("解析字段不对：%+v", n)
	}
	toml := RenderYamabikoTOML(n, defaultSettings())
	for _, want := range []string{
		`password     = "secret123"`,
		`exits        = ["dedirock-Tsubasa=23.238.13.36:26800"]`,
		`socks-listen = "127.0.0.1:1080"`,
		`paths        = 4`,
		`hop          = "10m"`,
		`look         = "quic"`,
		`look-name    = "www.bing.com"`,
		"enabled = true",
	} {
		if !strings.Contains(toml, want) {
			t.Errorf("quic 配置缺少 %s:\n%s", want, toml)
		}
	}
	if strings.Contains(toml, "[obfs]") {
		t.Errorf("quic 模式不应含 [obfs]:\n%s", toml)
	}

	// 2. obfs=tls 节点
	n2, err := ParseURI("tsubasa://pw456@[2001:db8::1]:15300?obfs=tls#中文节点 1")
	if err != nil {
		t.Fatalf("解析 obfs IPv6 节点失败：%v", err)
	}
	toml2 := RenderYamabikoTOML(n2, defaultSettings())
	if !strings.Contains(toml2, "[obfs]") || !strings.Contains(toml2, `prefix  = "tls"`) {
		t.Errorf("obfs 配置不对:\n%s", toml2)
	}
	if !strings.Contains(toml2, `exits        = ["1=[2001:db8::1]:15300"]`) {
		t.Errorf("中文标签清理不对:\n%s", toml2)
	}

	// 3. TCP 回退节点不应写 paths/hop
	n3, err := ParseURI("tsubasa://pw789@1.2.3.4:443?transport=tcp&look=tls&sni=www.bing.com#tcp-backup")
	if err != nil {
		t.Fatalf("解析 TCP 节点失败：%v", err)
	}
	toml3 := RenderYamabikoTOML(n3, defaultSettings())
	if strings.Contains(toml3, "paths") || strings.Contains(toml3, "hop") {
		t.Errorf("TCP 节点不应写 paths/hop:\n%s", toml3)
	}
	if !strings.Contains(toml3, `transport    = "tcp"`) || !strings.Contains(toml3, `look         = "tls"`) {
		t.Errorf("TCP 节点缺少 transport/look:\n%s", toml3)
	}

	// 4. 冲突参数应拒绝
	for _, bad := range []string{
		"http://example.com",
		"tsubasa://1.2.3.4:15300",
		"tsubasa://pw@1.2.3.4:15300?look=quic&obfs=tls&sni=www.bing.com",
		"tsubasa://pw@1.2.3.4:15300?look=quic",
		"tsubasa://pw@1.2.3.4:15300?transport=tcp&look=quic&sni=www.bing.com",
		"tsubasa://pw@1.2.3.4:15300?via=chainpw",
	} {
		if _, err := ParseURI(bad); err == nil {
			t.Errorf("非法链接未拒绝：%s", bad)
		}
	}
}

func TestParseLinksBase64(t *testing.T) {
	raw := "vless://ignored@1.1.1.1:443#v\ntsubasa://pw1@1.2.3.4:25000?obfs=tls#n1\ntsubasa://pw2@5.6.7.8:26000?look=quic&sni=www.bing.com#n2\n"
	enc := base64.StdEncoding.EncodeToString([]byte(raw))
	nodes, err := ParseLinks(enc)
	if err != nil {
		t.Fatalf("解析 base64 订阅失败：%v", err)
	}
	if len(nodes) != 2 || nodes[0].Name != "n1" || nodes[1].Name != "n2" {
		t.Fatalf("解析结果不对：%+v", nodes)
	}
}

func TestDiagnoseLog(t *testing.T) {
	n := Node{Name: "dd", Server: "23.238.13.36:26800"}
	if got := diagnoseLog("read udp 198.18.0.1:53446->23.238.13.36:26800: read: no route to host", n); !strings.Contains(got, "23.238.13.36") || !strings.Contains(got, "DIRECT") {
		t.Fatalf("未识别代理拦截报错：%q", got)
	}
	if got := diagnoseLog("crypto: no protocol version in common", n); !strings.Contains(got, "版本不匹配") {
		t.Fatalf("未识别版本不匹配：%q", got)
	}
}

func TestParseYamabikoVersion(t *testing.T) {
	if got := parseYamabikoVersion("yamabiko 310.30 (wire protocol 2; go1.27.3 darwin/arm64; fec amx)\n"); got != "310.30" {
		t.Fatalf("版本解析失败：%q", got)
	}
}

func TestIsUnsafeRemoveDir(t *testing.T) {
	if !isUnsafeRemoveDir("/") {
		t.Errorf("根目录应被判定为高危")
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		if !isUnsafeRemoveDir(home) {
			t.Errorf("主目录 %s 应被判定为高危", home)
		}
		if isUnsafeRemoveDir(filepath.Join(home, ".tsubasa-cli")) {
			t.Errorf("正常数据目录不应被误判为高危")
		}
	}
	if isUnsafeRemoveDir(t.TempDir()) {
		t.Errorf("临时目录不应被误判为高危")
	}
}
