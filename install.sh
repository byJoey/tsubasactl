#!/bin/sh
# tsb 客户端一键安装脚本，支持 macOS 与 Linux (amd64 / arm64)
set -e

case "$(uname -s)" in
    Darwin) os=darwin ;;
    Linux)  os=linux ;;
    *) echo "暂不支持 $(uname -s)，Windows 请直接到 Releases 下载 tsb-windows-amd64.exe"; exit 1 ;;
esac

case "$(uname -m)" in
    x86_64|amd64)  arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    *) echo "暂不支持架构 $(uname -m)"; exit 1 ;;
esac

url="https://github.com/byJoey/tsubasactl/releases/latest/download/tsb-${os}-${arch}"

# 优先装进 PATH 里当前用户可直接写的目录，免 root
pick_dir() {
    for d in /opt/homebrew/bin /usr/local/bin; do
        if [ -d "$d" ] && [ -w "$d" ]; then
            printf '%s' "$d"
            return
        fi
    done
    mkdir -p "$HOME/.local/bin"
    printf '%s' "$HOME/.local/bin"
}

dir=$(pick_dir)
dst="$dir/tsb"

echo "下载 tsb (${os}/${arch}) 到 ${dst}"
if command -v curl >/dev/null 2>&1; then
    curl -fL --progress-bar "$url" -o "${dst}.new"
elif command -v wget >/dev/null 2>&1; then
    wget -O "${dst}.new" "$url"
else
    echo "需要 curl 或 wget，请先安装其中一个"
    exit 1
fi

chmod +x "${dst}.new"
if [ "$os" = "darwin" ]; then
    xattr -d com.apple.quarantine "${dst}.new" 2>/dev/null || true
fi
mv -f "${dst}.new" "$dst"
echo "安装完成：${dst}"

case ":$PATH:" in
    *":$dir:"*) ;;
    *) echo "提示：${dir} 不在当前 PATH 里，运行可直接敲 ${dst}，或把 ${dir} 加进 PATH" ;;
esac

if [ -r /dev/tty ] && ( : < /dev/tty ) 2>/dev/null; then
    exec "$dst" "$@" </dev/tty
fi
