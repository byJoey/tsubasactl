package main

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const yamabikoRepo = "AFK-in-RL/yamabiko"

func coreBinPath() string {
	name := "yamabiko"
	if runtime.GOOS == "windows" {
		name = "yamabiko.exe"
	}
	return filepath.Join(dataDir(), "bin", name)
}

func parseYamabikoVersion(out string) string {
	line := strings.SplitN(strings.TrimSpace(out), "\n", 2)[0]
	f := strings.Fields(line)
	if len(f) >= 2 && f[0] == "yamabiko" {
		return f[1]
	}
	return ""
}

func coreVersion() string {
	out, err := exec.Command(coreBinPath(), "-version").CombinedOutput()
	if err != nil {
		return ""
	}
	return parseYamabikoVersion(string(out))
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

func yamabikoAssetURL(ver string) (string, bool, error) {
	switch runtime.GOOS {
	case "darwin":
		if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
			return "", false, fmt.Errorf("macOS 不支持的架构：%s", runtime.GOARCH)
		}
		return fmt.Sprintf("https://github.com/%s/releases/download/v%s/yamabiko-%s-darwin-%s.tar.gz", yamabikoRepo, ver, ver, runtime.GOARCH), false, nil
	case "linux":
		if runtime.GOARCH != "arm64" && runtime.GOARCH != "amd64" {
			return "", false, fmt.Errorf("Linux 只支持 amd64 和 arm64，当前架构：%s", runtime.GOARCH)
		}
		return fmt.Sprintf("https://github.com/%s/releases/download/v%s/yamabiko-%s-linux-%s.tar.gz", yamabikoRepo, ver, ver, runtime.GOARCH), false, nil
	case "windows":
		if runtime.GOARCH != "amd64" {
			return "", false, fmt.Errorf("Windows 官方只提供 amd64 版本，当前架构：%s", runtime.GOARCH)
		}
		return fmt.Sprintf("https://github.com/%s/releases/download/v%s/yamabiko-%s-windows-amd64.zip", yamabikoRepo, ver, ver), true, nil
	default:
		return "", false, fmt.Errorf("暂不支持当前系统：%s/%s", runtime.GOOS, runtime.GOARCH)
	}
}

func ensureCore() error {
	if coreVersion() != "" {
		return nil
	}
	return installCore("")
}

func installCore(ver string) error {
	if ver == "" {
		info("正在查询官方 yamabiko 最新版本...")
		ver = ghLatest(yamabikoRepo)
	}
	if ver == "" {
		return errors.New("拿不到 yamabiko 最新版本号，请检查能否访问 GitHub")
	}
	u, isZip, err := yamabikoAssetURL(ver)
	if err != nil {
		return err
	}
	info("下载官方 yamabiko %s (%s/%s)", ver, runtime.GOOS, runtime.GOARCH)
	info("许可说明：上游 yamabiko / tsubasa 为 PolyForm Noncommercial 非商业许可，仅限个人非商业使用")

	c := &http.Client{Timeout: 5 * time.Minute}
	resp, err := c.Get(u)
	if err != nil {
		return fmt.Errorf("下载失败：%v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("下载失败（HTTP %d）：%s", resp.StatusCode, u)
	}

	dst := coreBinPath()
	if err := os.MkdirAll(filepath.Dir(dst), 0755); err != nil {
		return err
	}
	tmpNew := dst + ".new"
	os.Remove(tmpNew)

	if isZip {
		tmpZip := dst + ".zip.tmp"
		defer os.Remove(tmpZip)
		zf, err := os.OpenFile(tmpZip, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
		if err != nil {
			return err
		}
		_, err = io.Copy(zf, resp.Body)
		zf.Close()
		if err != nil {
			return fmt.Errorf("下载不完整：%v", err)
		}
		if err := extractFromZip(tmpZip, "yamabiko.exe", tmpNew); err != nil {
			os.Remove(tmpNew)
			return err
		}
	} else {
		if err := extractFromTarGz(resp.Body, "yamabiko", tmpNew); err != nil {
			os.Remove(tmpNew)
			return err
		}
	}

	if runtime.GOOS == "darwin" {
		_ = exec.Command("xattr", "-d", "com.apple.quarantine", tmpNew).Run()
	}

	oldPath := dst + ".old"
	hadOld := false
	if _, err := os.Stat(dst); err == nil {
		_ = os.Remove(oldPath)
		if err := os.Rename(dst, oldPath); err == nil {
			hadOld = true
		}
	}
	if err := os.Rename(tmpNew, dst); err != nil {
		if hadOld {
			_ = os.Rename(oldPath, dst)
		}
		return err
	}
	if v := coreVersion(); v == "" {
		os.Remove(dst)
		if hadOld {
			_ = os.Rename(oldPath, dst)
		}
		return errors.New("下载的 yamabiko 二进制无法运行，已回退")
	} else {
		if hadOld {
			_ = os.Remove(oldPath)
		}
		ok("yamabiko 核心已就绪：%s", v)
		return nil
	}
}

func extractFromTarGz(r io.Reader, wantBase, dst string) error {
	gz, err := gzip.NewReader(r)
	if err != nil {
		return fmt.Errorf("压缩包解不开：%v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("压缩包里没找到 %s", wantBase)
		}
		if err != nil {
			return fmt.Errorf("读取压缩包失败：%v", err)
		}
		if h.Typeflag != tar.TypeReg || path.Base(h.Name) != wantBase {
			continue
		}
		f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return err
		}
		_, err = io.Copy(f, tr)
		f.Close()
		return err
	}
}

func extractFromZip(zipPath, wantBase, dst string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("zip 包解不开：%v", err)
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if !strings.EqualFold(path.Base(strings.ReplaceAll(f.Name, "\\", "/")), wantBase) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			rc.Close()
			return err
		}
		_, err = io.Copy(out, rc)
		rc.Close()
		out.Close()
		return err
	}
	return fmt.Errorf("zip 包里没找到 %s", wantBase)
}
