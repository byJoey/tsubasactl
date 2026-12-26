#!/bin/sh
# Tsubasa (tsubasa-tun) 独立一键安装与管理脚本
# 支持 Debian / Ubuntu / CentOS / Alma / Rocky (systemd) 与 Alpine (OpenRC)，架构支持 amd64 / arm64
# 注意：上游 AFK-in-RL/tsubasa 采用 PolyForm Noncommercial 1.0.0 许可，仅限个人非商业使用

set -eu

CONF_DIR="/etc/tsubasa"
CONF_FILE="$CONF_DIR/exit.toml"
META_FILE="$CONF_DIR/meta.env"
INFO_FILE="$CONF_DIR/client.txt"
BIN_PATH="/usr/local/bin/tsubasa-tun"
CTL_PATH="/usr/local/bin/tsb"
ROUTE_BIN="/usr/local/libexec/tsubasa-route"
SVC_NAME="tsubasa-tun"
TSB_GROUP="tsubasa"
TS_REPO="AFK-in-RL/tsubasa"
RELEASE_BASE="https://github.com/byJoey/tsubasactl/releases/latest/download"
SCRIPT_URL="${RELEASE_BASE}/server.sh"
FW_TAG="tsubasa-allow"

# 经实测同时满足国内可直连、HTTP/3 QUIC、X25519MLKEM768 混合密钥交换且 ConnID >= 8 的回落站
# 排除 Cloudflare 边缘站点，避免不校验 SNI 的回落透传被当作 CF 反代白嫖
LOOK_SITES="www.bing.com www.intel.com www.dell.com www.mozilla.org cdn.jsdelivr.net www.figma.com"

INIT_SYS=""
PKG_MGR=""
ARCH=""

# ── 输出与输入 ────────────────────────────────────────
info() { printf '· %s\n' "$*" >&2; }
ok()   { printf '✓ %s\n' "$*" >&2; }
warn() { printf '! %s\n' "$*" >&2; }
die()  { printf '✗ %s\n' "$*" >&2; exit 1; }
hr()   { printf '%s\n' "────────────────────────────────────────────" >&2; }

have() { command -v "$1" >/dev/null 2>&1; }

# 管道运行 (curl ... | sh) 时从 /dev/tty 读交互输入，没有 tty 则回退 stdin
TTY_IN=""
init_tty() {
	if [ -t 0 ]; then
		TTY_IN=""
	elif [ -r /dev/tty ] && ( : < /dev/tty ) 2>/dev/null; then
		TTY_IN="/dev/tty"
	else
		TTY_IN=""
	fi
}

read_line() {
	_ans=""
	if [ -n "$TTY_IN" ]; then
		IFS= read -r _ans < "$TTY_IN" || true
	else
		IFS= read -r _ans || true
	fi
	printf '%s' "$_ans"
}

ask() {
	_prompt=$1
	_def=${2:-}
	if [ -n "$_def" ]; then
		printf '%s [%s]: ' "$_prompt" "$_def" >&2
	else
		printf '%s: ' "$_prompt" >&2
	fi
	_v=$(read_line)
	if [ -z "$_v" ]; then
		printf '%s' "$_def"
	else
		printf '%s' "$_v"
	fi
}

confirm() {
	_prompt=$1
	_def=${2:-n}
	printf '%s (y/n) [%s]: ' "$_prompt" "$_def" >&2
	_v=$(read_line)
	[ -z "$_v" ] && _v="$_def"
	case "$_v" in
		y|Y|yes|YES) return 0 ;;
		*) return 1 ;;
	esac
}

pause() {
	printf '按回车继续...' >&2
	read_line >/dev/null
}

# ── 环境检测 ──────────────────────────────────────────
need_root() {
	if [ "$(id -u)" != "0" ]; then
		die "请用 root 运行"
	fi
}

detect_env() {
	_os=$(uname -s)
	[ "$_os" = "Linux" ] || die "只支持 Linux"

	case "$(uname -m)" in
		x86_64|amd64) ARCH="amd64" ;;
		aarch64|arm64) ARCH="arm64" ;;
		*) die "Tsubasa 官方只提供 amd64 和 arm64 版本，当前架构 $(uname -m) 不支持" ;;
	esac

	if have apt-get; then PKG_MGR="apt"
	elif have dnf; then PKG_MGR="dnf"
	elif have yum; then PKG_MGR="yum"
	elif have apk; then PKG_MGR="apk"
	fi

	if have systemctl && [ -d /run/systemd/system ]; then
		INIT_SYS="systemd"
	elif have rc-service; then
		INIT_SYS="openrc"
	else
		die "没找到 systemd 或 OpenRC，这个系统用不了"
	fi
}

pkg_install() {
	case "$PKG_MGR" in
		apt)
			if DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null 2>&1; then
				return 0
			fi
			apt-get update -qq >/dev/null 2>&1 || true
			DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$@" >/dev/null 2>&1
			;;
		dnf|yum) "$PKG_MGR" install -y -q "$@" >/dev/null 2>&1 ;;
		apk) apk add --no-cache -q "$@" >/dev/null 2>&1 ;;
		*) return 1 ;;
	esac
}

ensure_tools() {
	if ! have curl && ! have wget; then
		info "安装 curl"
		pkg_install curl ca-certificates || die "装不上 curl，请先手动安装"
	fi
	if ! have tar || ! have gzip; then
		info "安装 tar 与 gzip"
		pkg_install tar gzip || die "装不上 tar / gzip"
	fi
}

http_download() {
	_url=$1
	_dst=$2
	if have curl; then
		curl -fsSL --connect-timeout 15 --max-time 300 -o "$_dst" "$_url"
	else
		wget -q -T 30 -O "$_dst" "$_url"
	fi
}

# 跟 releases/latest 跳转拿最新版本号，不走 GitHub API 避免限流
gh_latest() {
	_url="https://github.com/$1/releases/latest"
	_loc=""
	if have curl; then
		_loc=$(curl -fsSI --connect-timeout 15 --max-time 20 "$_url" 2>/dev/null | tr -d '\r' | awk 'tolower($1)=="location:"{print $2; exit}')
	else
		_loc=$(wget --spider --max-redirect=0 -T 20 "$_url" 2>&1 | tr -d '\r' | awk '/^Location:/{print $2; exit}')
	fi
	case "$_loc" in
		*/tag/*)
			_tag=${_loc##*/tag/}
			printf '%s' "${_tag#v}"
			;;
	esac
}

# ── 状态与版本 ────────────────────────────────────────
ts_version() {
	if [ -x "$BIN_PATH" ]; then
		"$BIN_PATH" -version 2>/dev/null | awk 'NR==1 && $1=="tsubasa-tun"{print $2}'
	fi
}

load_meta() {
	TS_PORT=""
	TS_PORT_END="0"
	TS_PUB_PORT=""
	TS_PORT_MODE=""
	TS_PASSWORD=""
	TS_TUN_ADDR=""
	TS_IP4=""
	TS_IP6=""
	TS_LOOK="quic"
	TS_LOOK_SITE=""
	TS_TCP_PORT=""
	TS_TCP_PUB_PORT=""
	TS_MAX_RATE=""
	TS_TAIL_REPAIR="1"
	if [ -f "$META_FILE" ]; then
		# shellcheck disable=SC1090
		. "$META_FILE"
	fi
	[ -n "$TS_LOOK" ] || TS_LOOK="obfs"
	[ -n "$TS_TAIL_REPAIR" ] || TS_TAIL_REPAIR="1"
}

save_meta() {
	mkdir -p "$CONF_DIR"
	chmod 700 "$CONF_DIR"
	cat > "$META_FILE.tmp" <<EOF
TS_PORT='$TS_PORT'
TS_PORT_END='$TS_PORT_END'
TS_PUB_PORT='$TS_PUB_PORT'
TS_PORT_MODE='$TS_PORT_MODE'
TS_PASSWORD='$TS_PASSWORD'
TS_TUN_ADDR='$TS_TUN_ADDR'
TS_IP4='$TS_IP4'
TS_IP6='$TS_IP6'
TS_LOOK='$TS_LOOK'
TS_LOOK_SITE='$TS_LOOK_SITE'
TS_TCP_PORT='$TS_TCP_PORT'
TS_TCP_PUB_PORT='$TS_TCP_PUB_PORT'
TS_MAX_RATE='$TS_MAX_RATE'
TS_TAIL_REPAIR='$TS_TAIL_REPAIR'
EOF
	chmod 600 "$META_FILE.tmp"
	mv "$META_FILE.tmp" "$META_FILE"
}

rand_pass() {
	dd if=/dev/urandom bs=1024 count=1 2>/dev/null | tr -dc 'a-z0-9' | head -c 32
}

rand_num() {
	_lo=$1
	_hi=$2
	_span=$((_hi - _lo + 1))
	_n=$(od -An -N2 -tu2 /dev/urandom 2>/dev/null | tr -d ' ')
	[ -z "$_n" ] && _n=12345
	printf '%d' $((_lo + (_n % _span)))
}

pick_default_look_site() {
	_cnt=0
	for _s in $LOOK_SITES; do _cnt=$((_cnt + 1)); done
	_idx=$(rand_num 1 "$_cnt")
	_i=0
	for _s in $LOOK_SITES; do
		_i=$((_i + 1))
		if [ "$_i" = "$_idx" ]; then
			printf '%s' "$_s"
			return 0
		fi
	done
	printf 'www.bing.com'
}

# ── 网络与端口 ────────────────────────────────────────
detect_ip() {
	_v4=""
	_v6=""
	if have curl; then
		_v4=$(curl -4 -fsS --connect-timeout 6 --max-time 8 "https://1.1.1.1/cdn-cgi/trace" 2>/dev/null | awk -F= '$1=="ip"{print $2; exit}') || true
		_v6=$(curl -6 -fsS --connect-timeout 6 --max-time 8 "https://[2606:4700:4700::1111]/cdn-cgi/trace" 2>/dev/null | awk -F= '$1=="ip"{print $2; exit}') || true
	else
		_v4=$(wget -4 -qO- -T 8 "https://1.1.1.1/cdn-cgi/trace" 2>/dev/null | awk -F= '$1=="ip"{print $2; exit}') || true
		_v6=$(wget -6 -qO- -T 8 "https://[2606:4700:4700::1111]/cdn-cgi/trace" 2>/dev/null | awk -F= '$1=="ip"{print $2; exit}') || true
	fi
	[ -n "$_v4" ] || [ -n "$_v6" ] || die "拿不到公网 IP，请检查网络"
	TS_IP4="$_v4"
	TS_IP6="$_v6"
}

has_local_ip() {
	_want=$1
	[ -n "$_want" ] || return 1
	if have ip; then
		ip -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 | grep -Fxq -- "$_want"
		return $?
	fi
	return 1
}

proc_files_for() {
	_proto=$1
	_fs=""
	[ -r "/proc/net/${_proto}" ] && _fs="/proc/net/${_proto}"
	[ -r "/proc/net/${_proto}6" ] && _fs="$_fs /proc/net/${_proto}6"
	printf '%s' "$_fs"
}

sock_port_busy() {
	_proto=$1
	_p=$2
	_slo=${3:-0}
	_shi=${4:-0}
	if [ "$_slo" -gt 0 ] && [ "$_p" -ge "$_slo" ] && [ "$_p" -le "$_shi" ]; then
		return 1
	fi
	_fs=$(proc_files_for "$_proto")
	[ -n "$_fs" ] || return 1
	_st="07"
	[ "$_proto" = "tcp" ] && _st="0A"
	_hex=$(printf '%04X' "$_p")
	# shellcheck disable=SC2086
	awk -v h=":$_hex" -v st="$_st" 'FNR>1 && $4==st && index(toupper($2), h) == length($2)-length(h)+1 { found=1; exit } END { exit !found }' $_fs 2>/dev/null
}

udp_port_busy() { sock_port_busy udp "$1" "${2:-0}" "${3:-0}"; }
tcp_port_busy() { sock_port_busy tcp "$1" "${2:-0}" "${3:-0}"; }

sock_port_ours() {
	_proto=$1
	_p=$2
	_fs=$(proc_files_for "$_proto")
	[ -n "$_fs" ] || return 1
	_st="07"
	[ "$_proto" = "tcp" ] && _st="0A"
	_hex=$(printf '%04X' "$_p")
	# shellcheck disable=SC2086
	_inodes=$(awk -v h=":$_hex" -v st="$_st" 'FNR>1 && $4==st && index(toupper($2), h) == length($2)-length(h)+1 { print $10 }' $_fs 2>/dev/null)
	[ -n "$_inodes" ] || return 1
	for _pid in /proc/[0-9]*; do
		[ -r "$_pid/cmdline" ] || continue
		_cmd=$(tr '\0' ' ' < "$_pid/cmdline" 2>/dev/null || true)
		case "$_cmd" in
			*"$CONF_FILE"*)
				for _fd in "$_pid"/fd/*; do
					_lnk=$(readlink "$_fd" 2>/dev/null || true)
					for _in in $_inodes; do
						if [ "$_lnk" = "socket:[$_in]" ]; then
							return 0
						fi
					done
				done
				;;
		esac
	done
	return 1
}

udp_port_ours() { sock_port_ours udp "$1"; }
tcp_port_ours() { sock_port_ours tcp "$1"; }

free_udp_block() {
	_width=$1
	_slo=${2:-0}
	_shi=${3:-0}
	_i=0
	while [ "$_i" -lt 60 ]; do
		_a=$(rand_num 20000 $((60000 - _width)))
		_clash=0
		_p=$_a
		while [ "$_p" -lt $((_a + _width)) ]; do
			if udp_port_busy "$_p" "$_slo" "$_shi"; then
				_clash=1
				break
			fi
			_p=$((_p + 1))
		done
		if [ "$_clash" = "0" ]; then
			printf '%d' "$_a"
			return 0
		fi
		_i=$((_i + 1))
	done
	printf '%d' "$(rand_num 20000 59000)"
}

# 映射端口和知名低位端口（如 443，免得连带占用 445 等高危封禁端口）走单端口
calc_range_end() {
	_start=$1
	_mode=$2
	_slo=${3:-0}
	_shi=${4:-0}
	if [ "$_mode" = "mapped" ] || [ "$_start" -lt 1024 ] || [ $((_start + 7)) -gt 65535 ]; then
		printf '0'
		return 0
	fi
	_p=$((_start + 1))
	while [ "$_p" -le $((_start + 7)) ]; do
		if udp_port_busy "$_p" "$_slo" "$_shi"; then
			printf '0'
			return 0
		fi
		_p=$((_p + 1))
	done
	printf '%d' $((_start + 7))
}

pick_tun_addr() {
	_used=""
	if have ip; then
		_used=$(ip -4 -o addr show 2>/dev/null | awk '{print $4}' | cut -d/ -f1 || true)
	fi
	_i=0
	while [ "$_i" -lt 255 ]; do
		if ! printf '%s\n' "$_used" | grep -q -- "^10\.9\.${_i}\."; then
			printf '10.9.%d.1/24' "$_i"
			return 0
		fi
		_i=$((_i + 1))
	done
	printf '10.9.0.1/24'
}

check_ts_env() {
	if [ ! -c /dev/net/tun ] || ! ( : <> /dev/net/tun ) 2>/dev/null; then
		die "打不开 /dev/net/tun。tsubasa-tun 需要 TUN 设备，容器请在服务商后台开启 TUN/TAP"
	fi
	if ! have nft && ! have iptables; then
		info "Tsubasa 网关转发需要 iptables，先装上"
		if [ "$PKG_MGR" = "apk" ]; then
			pkg_install iptables ip6tables || true
		else
			pkg_install iptables || true
		fi
	fi
	if ! have nft && ! have iptables; then
		die "机器上没有 nft 也没有 iptables，Tsubasa 开不了 NAT 转发"
	fi
}

# ── 安装二进制 ────────────────────────────────────────
install_bin() {
	_ver=${1:-}
	if [ -z "$_ver" ]; then
		_ver=$(gh_latest "$TS_REPO")
	fi
	[ -n "$_ver" ] || die "拿不到 Tsubasa 最新版本号，请检查能不能访问 GitHub"

	_url="https://github.com/${TS_REPO}/releases/download/v${_ver}/tsubasa-${_ver}-linux-${ARCH}.tar.gz"
	info "下载 tsubasa-tun ${_ver} (${ARCH})"
	_tmp=$(mktemp -d)
	if ! http_download "$_url" "$_tmp/tsubasa.tar.gz"; then
		rm -rf "$_tmp"
		die "tsubasa-tun 下载失败: $_url"
	fi
	_member=$(tar -tzf "$_tmp/tsubasa.tar.gz" 2>/dev/null | grep -E '(^|/)tsubasa-tun$' | head -n 1 || true)
	if [ -z "$_member" ]; then
		rm -rf "$_tmp"
		die "压缩包里没找到 tsubasa-tun"
	fi
	tar -xzf "$_tmp/tsubasa.tar.gz" -C "$_tmp" "$_member"
	chmod 755 "$_tmp/$_member"
	mkdir -p "$(dirname "$BIN_PATH")"
	[ -f "$BIN_PATH" ] && cp -f "$BIN_PATH" "$BIN_PATH.old"
	mv -f "$_tmp/$_member" "$BIN_PATH"
	rm -rf "$_tmp"

	_got=$(ts_version)
	if [ -z "$_got" ]; then
		if [ -f "$BIN_PATH.old" ]; then
			mv -f "$BIN_PATH.old" "$BIN_PATH"
		else
			rm -f "$BIN_PATH"
		fi
		die "tsubasa-tun 跑不起来"
	fi
	ok "tsubasa-tun $_got"
}

install_self() {
	_src=${0:-}
	if [ -f "$_src" ] && [ "$_src" != "$CTL_PATH" ]; then
		if head -n 2 "$_src" 2>/dev/null | grep -q "tsubasa-tun"; then
			cp -f "$_src" "$CTL_PATH.tmp"
			chmod 755 "$CTL_PATH.tmp"
			mv -f "$CTL_PATH.tmp" "$CTL_PATH"
			return 0
		fi
	fi
	if [ ! -x "$CTL_PATH" ] && [ -n "${SCRIPT_URL:-}" ]; then
		if http_download "$SCRIPT_URL" "$CTL_PATH.tmp" 2>/dev/null; then
			chmod 755 "$CTL_PATH.tmp"
			mv -f "$CTL_PATH.tmp" "$CTL_PATH"
		else
			rm -f "$CTL_PATH.tmp"
			warn "未能自动保存管理脚本到 $CTL_PATH，后续可手动下载 server.sh"
		fi
	fi
}

# ── 服务管理 ──────────────────────────────────────────
ensure_tsb_group() {
	if have getent && getent group "$TSB_GROUP" >/dev/null 2>&1; then
		return 0
	fi
	if have groupadd; then
		groupadd -r "$TSB_GROUP" >/dev/null 2>&1 || true
	elif have addgroup; then
		addgroup -S "$TSB_GROUP" >/dev/null 2>&1 || true
	fi
}

write_service() {
	ensure_tsb_group
	if [ "$INIT_SYS" = "systemd" ]; then
		cat > "/etc/systemd/system/${SVC_NAME}.service" <<EOF
[Unit]
Description=Tsubasa UDP tunnel gateway
After=network-online.target
Wants=network-online.target

[Service]
Group=${TSB_GROUP}
ExecStart=${BIN_PATH} -config ${CONF_FILE}
Restart=on-failure
RestartSec=3
TimeoutStopSec=10
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF
		systemctl daemon-reload
	else
		cat > "/etc/init.d/${SVC_NAME}" <<EOF
#!/sbin/openrc-run
name="${SVC_NAME}"
command="${BIN_PATH}"
command_args="-config ${CONF_FILE}"
supervisor=supervise-daemon
respawn_delay=3
output_log="/var/log/${SVC_NAME}.log"
error_log="/var/log/${SVC_NAME}.log"
depend() { after net firewall; }
EOF
		chmod 755 "/etc/init.d/${SVC_NAME}"
	fi
}

svc_do() {
	_act=$1
	if [ "$INIT_SYS" = "systemd" ]; then
		if [ "$_act" = "start" ] || [ "$_act" = "restart" ]; then
			systemctl reset-failed "$SVC_NAME" >/dev/null 2>&1 || true
		fi
		systemctl "$_act" "$SVC_NAME"
	else
		rc-service "$SVC_NAME" "$_act"
	fi
}

svc_enable() {
	if [ "$INIT_SYS" = "systemd" ]; then
		systemctl enable "$SVC_NAME" >/dev/null 2>&1 || true
	else
		rc-update add "$SVC_NAME" default >/dev/null 2>&1 || true
	fi
}

svc_disable() {
	if [ "$INIT_SYS" = "systemd" ]; then
		systemctl disable --now "$SVC_NAME" >/dev/null 2>&1 || true
	else
		rc-service "$SVC_NAME" stop >/dev/null 2>&1 || true
		rc-update del "$SVC_NAME" default >/dev/null 2>&1 || true
	fi
}

svc_active() {
	if [ "$INIT_SYS" = "systemd" ]; then
		systemctl is-active --quiet "$SVC_NAME" 2>/dev/null
	else
		rc-service "$SVC_NAME" status >/dev/null 2>&1
	fi
}

svc_log() {
	_n=${1:-50}
	_follow=${2:-0}
	if [ "$INIT_SYS" = "systemd" ]; then
		if [ "$_follow" = "1" ]; then
			journalctl -u "$SVC_NAME" --no-pager -o short -n "$_n" -f
		else
			journalctl -u "$SVC_NAME" --no-pager -o short -n "$_n"
		fi
	else
		_lf="/var/log/${SVC_NAME}.log"
		if [ ! -f "$_lf" ]; then
			info "还没有日志文件"
			return
		fi
		if [ "$_follow" = "1" ]; then
			tail -n "$_n" -f "$_lf"
		else
			tail -n "$_n" "$_lf"
		fi
	fi
}

# ── 防火墙 ────────────────────────────────────────────
fw_insert_pos() {
	_bin=$1
	_managed=$2
	"$_bin" -S INPUT 2>/dev/null | awk -v managed="$_managed" '
		$1 == "-P" && $2 == "INPUT" && $3 == "DROP" { pdrop = 1 }
		$1 == "-A" && $2 == "INPUT" {
			n++
			if ($0 !~ /(-s |-d |--dport|--sport|--ctstate|--state)/ && $0 ~ /-j (REJECT|DROP)/) {
				print n
				found = 1
				exit
			}
		}
		END {
			if (!found && pdrop && managed == 0) print 0
		}
	'
}

fw_persist_line() {
	_file=$1
	_restore=$2
	_line=$3
	[ -f "$_file" ] || return 0
	have "$_restore" || return 0
	grep -Fqx -- "$_line" "$_file" && return 0

	_bak="${_file}.tsubasa.bak"
	if [ ! -f "$_bak" ]; then
		cp -p "$_file" "$_bak" 2>/dev/null || return 0
		chmod 600 "$_bak" 2>/dev/null || true
	fi

	_tmp=$(mktemp)
	awk -v newline="$_line" '
		BEGIN { in_filter = 0; inserted = 0 }
		/^\*filter[[:space:]]*$/ { in_filter = 1; print; next }
		in_filter && !inserted && /^-A INPUT / && $0 !~ /(-s |-d |--dport|--sport|--ctstate|--state)/ && $0 ~ /-j (REJECT|DROP)/ {
			print newline
			inserted = 1
			print
			next
		}
		in_filter && /^COMMIT[[:space:]]*$/ {
			if (!inserted) {
				print newline
				inserted = 1
			}
			in_filter = 0
			print
			next
		}
		{ print }
	' "$_file" > "$_tmp"

	if "$_restore" --test < "$_tmp" >/dev/null 2>&1; then
		cat "$_tmp" > "$_file"
	else
		warn "持久化写入 $_file 校验失败，机器重启后请确认防火墙放行"
	fi
	rm -f "$_tmp"
}

fw_open_proto() {
	_ps=$1
	_proto=$2
	_managed=0
	if have ufw && ufw status 2>/dev/null | grep -q "Status: active"; then
		_managed=1
		if ufw allow "${_ps}/${_proto}" >/dev/null 2>&1; then
			info "ufw 已放行 ${_ps}/${_proto}"
		fi
	fi
	if have firewall-cmd && firewall-cmd --state >/dev/null 2>&1; then
		_managed=1
		_fwp=$(printf '%s' "$_ps" | tr ':' '-')
		firewall-cmd -q --permanent --add-port="${_fwp}/${_proto}" >/dev/null 2>&1 || true
		firewall-cmd -q --reload >/dev/null 2>&1 || true
		info "firewalld 已放行 ${_ps}/${_proto}"
	fi
	for _fam in "iptables:iptables-restore:/etc/iptables/rules.v4" "ip6tables:ip6tables-restore:/etc/iptables/rules.v6"; do
		_bin=${_fam%%:*}
		_rest=${_fam#*:}
		_restore=${_rest%%:*}
		_file=${_rest#*:}
		have "$_bin" || continue
		_pos=$(fw_insert_pos "$_bin" "$_managed")
		[ -n "$_pos" ] || continue

		if "$_bin" -C INPUT -p "$_proto" -m "$_proto" --dport "$_ps" -j ACCEPT >/dev/null 2>&1; then
			continue
		fi
		if ! "$_bin" -C INPUT -p "$_proto" -m "$_proto" --dport "$_ps" -m comment --comment "$FW_TAG" -j ACCEPT >/dev/null 2>&1; then
			if [ "$_pos" -gt 0 ]; then
				"$_bin" -I INPUT "$_pos" -p "$_proto" -m "$_proto" --dport "$_ps" -m comment --comment "$FW_TAG" -j ACCEPT 2>/dev/null || \
				"$_bin" -I INPUT "$_pos" -p "$_proto" -m "$_proto" --dport "$_ps" -j ACCEPT 2>/dev/null || continue
			else
				"$_bin" -A INPUT -p "$_proto" -m "$_proto" --dport "$_ps" -m comment --comment "$FW_TAG" -j ACCEPT 2>/dev/null || \
				"$_bin" -A INPUT -p "$_proto" -m "$_proto" --dport "$_ps" -j ACCEPT 2>/dev/null || continue
			fi
		fi
		info "$_bin 已放行 ${_ps}/${_proto}"
		fw_persist_line "$_file" "$_restore" "-A INPUT -p ${_proto} -m ${_proto} --dport ${_ps} -m comment --comment ${FW_TAG} -j ACCEPT"
	done
}

fw_open_udp() { fw_open_proto "$1" udp; }
fw_open_tcp() { fw_open_proto "$1" tcp; }

fw_cleanup() {
	for _fam in "iptables:iptables-restore:/etc/iptables/rules.v4" "ip6tables:ip6tables-restore:/etc/iptables/rules.v6"; do
		_bin=${_fam%%:*}
		_rest=${_fam#*:}
		_restore=${_rest%%:*}
		_file=${_rest#*:}
		if have "$_bin"; then
			{ "$_bin" -S INPUT 2>/dev/null | grep -- "--comment $FW_TAG" || true; } | while IFS= read -r _rule; do
				[ -n "$_rule" ] || continue
				# shellcheck disable=SC2086
				"$_bin" -D ${_rule#-A } >/dev/null 2>&1 || true
			done
		fi
		[ -f "$_file" ] || continue
		if grep -q -- "--comment $FW_TAG" "$_file" 2>/dev/null; then
			_tmp=$(mktemp)
			grep -v -- "--comment $FW_TAG" "$_file" > "$_tmp" || true
			if have "$_restore" && "$_restore" --test < "$_tmp" >/dev/null 2>&1; then
				cat "$_tmp" > "$_file"
				_bak="${_file}.tsubasa.bak"
				if [ -f "$_bak" ] && cmp -s "$_bak" "$_file"; then
					rm -f "$_bak"
				fi
			fi
			rm -f "$_tmp"
		fi
	done
}

# ── 配置生成与应用 ────────────────────────────────────
listen_spec() {
	if [ "${TS_PORT_END:-0}" -gt "${TS_PORT:-0}" ]; then
		printf ':%s-%s' "$TS_PORT" "$TS_PORT_END"
	else
		printf ':%s' "$TS_PORT"
	fi
}

write_config() {
	mkdir -p "$CONF_DIR"
	chmod 700 "$CONF_DIR"
	_ls=$(listen_spec)
	{
		printf 'mode = "server"\n'
		printf 'listen = "%s"\n' "$_ls"
		printf 'tun-addr = "%s"\n' "$TS_TUN_ADDR"
		printf 'gateway = true\n'
		printf 'streams = true\n'
		printf 'fec = true\n'
		printf 'multi = true\n'
		if [ "$TS_LOOK" = "quic" ]; then
			printf 'look = "quic"\n'
			printf 'look-site = "%s:443"\n' "$TS_LOOK_SITE"
		else
			printf 'obfs = true\n'
			printf 'obfs-prefix = "tls"\n'
		fi
		if [ -n "$TS_TCP_PORT" ]; then
			printf 'tcp-listen = ":%s"\n' "$TS_TCP_PORT"
		fi
		if [ -n "$TS_MAX_RATE" ]; then
			printf 'max-rate = "%s"\n' "$TS_MAX_RATE"
		fi
		if [ "$TS_TAIL_REPAIR" = "0" ]; then
			printf 'tail-repair = false\n'
		fi
		printf 'password = "%s"\n' "$TS_PASSWORD"
	} > "$CONF_FILE.tmp"
	chmod 600 "$CONF_FILE.tmp"
	mv -f "$CONF_FILE.tmp" "$CONF_FILE"
}

apply_service() {
	save_meta
	write_config
	write_service
	svc_enable
	svc_do restart

	_i=0
	while [ "$_i" -lt 20 ]; do
		_ok=1
		if ! udp_port_ours "$TS_PORT"; then
			_ok=0
		elif [ "${TS_PORT_END:-0}" -gt "$TS_PORT" ] && ! udp_port_ours "$TS_PORT_END"; then
			_ok=0
		elif [ -n "$TS_TCP_PORT" ] && ! tcp_port_ours "$TS_TCP_PORT"; then
			_ok=0
		fi
		if [ "$_ok" = "1" ]; then
			ok "服务已运行"
			return 0
		fi
		_i=$((_i + 1))
		sleep 0.3 2>/dev/null || sleep 1
	done
	svc_log 30 0
	die "端口没起来（UDP ${TS_PORT}${TS_TCP_PORT:+ / TCP $TS_TCP_PORT}），请看上面的日志"
}

# ── 客户端配置输出 ────────────────────────────────────
format_host_port() {
	_p=$1
	if [ -n "$TS_IP4" ]; then
		printf '%s:%s' "$TS_IP4" "$_p"
	else
		printf '[%s]:%s' "$TS_IP6" "$_p"
	fi
}

show_info() {
	load_meta
	if [ -z "$TS_PORT" ] || [ -z "$TS_PASSWORD" ]; then
		warn "还没安装 Tsubasa"
		return
	fi
	_host=$(hostname 2>/dev/null | cut -d. -f1 || printf 'vps')
	[ -z "$_host" ] && _host="vps"
	_hp=$(format_host_port "$TS_PUB_PORT")

	if [ "$TS_LOOK" = "quic" ]; then
		_uri="tsubasa://${TS_PASSWORD}@${_hp}?look=quic&sni=${TS_LOOK_SITE}#${_host}-Tsubasa"
		_mode_tip="伪装模式：quic 偷站（回落 ${TS_LOOK_SITE}:443，消除 50 包建连特征）"
		_socks_wire=$(cat <<EOF
look      = "quic"
look-name = "${TS_LOOK_SITE}"
EOF
)
	else
		_uri="tsubasa://${TS_PASSWORD}@${_hp}?obfs=tls#${_host}-Tsubasa"
		_mode_tip="伪装模式：obfs 混淆（obfs-prefix = tls）"
		_socks_wire=$(cat <<'EOF'
[obfs]
enabled = true
prefix  = "tls"
EOF
)
	fi

	_tcp_block=""
	if [ -n "$TS_TCP_PORT" ]; then
		_thp=$(format_host_port "${TS_TCP_PUB_PORT:-$TS_TCP_PORT}")
		if [ "$TS_LOOK" = "quic" ]; then
			_turi="tsubasa://${TS_PASSWORD}@${_thp}?transport=tcp&look=tls&sni=${TS_LOOK_SITE}#${_host}-Tsubasa-TCP"
		else
			_turi="tsubasa://${TS_PASSWORD}@${_thp}?transport=tcp&obfs=tls#${_host}-Tsubasa-TCP"
		fi
		_tcp_block="
【TCP 应急回退链接】UDP 被彻底封死时用（监听 TCP ${TS_TCP_PORT}）
${_turi}
"
	fi

	_range_tip="监听端口：UDP ${TS_PORT}（单端口）"
	if [ "${TS_PORT_END:-0}" -gt "$TS_PORT" ]; then
		_range_tip="监听范围：UDP ${TS_PORT}-${TS_PORT_END}（客户端填首端口 ${TS_PUB_PORT} 会自动发现其余端口）"
	fi
	_rate_tip="出口限速：不限"
	[ -n "$TS_MAX_RATE" ] && _rate_tip="出口限速：${TS_MAX_RATE}"

	cat > "$INFO_FILE.tmp" <<EOF
【Tsubasa 分享链接】给 Yamabiko 桌面面板 / TUN 模式导入
${_uri}
${_tcp_block}
${_mode_tip}
${_range_tip}
隧道网段：${TS_TUN_ADDR}   ${_rate_tip}

【Yamabiko 本地 SOCKS5/HTTP 代理模式配置】无需管理员权限，保存为 yamabiko.toml
password     = "${TS_PASSWORD}"
exits        = ["${_host}=${_hp}"]
socks-listen = "127.0.0.1:1080"
control      = "unix:yamabiko.sock"
paths        = 1
hop          = "10m"
${_socks_wire}

[fec]
enabled = true

【Yamabiko 全局 TUN 模式配置】需要管理员/root 权限，保存为 yamabiko.toml
nodes    = ["${_uri}"]
tun-addr = "${TS_TUN_ADDR%.*}.2/24"
control  = "unix:yamabiko.sock"
paths    = 1
hop      = "10m"

[fec]
enabled = true

说明：
- 客户端需用 Yamabiko（https://github.com/AFK-in-RL/yamabiko），Clash / v2rayN / 小火箭 / sing-box 暂不支持
- 配置文件里的 control 用于配合 Yamabiko 桌面图形面板接管核心，hop 每 10 分钟无感换源端口防长流特征
- 手机端目前暂不可日常使用（无 Android 版，iOS 仅有未实机运行过的未签名 IPA）
- 上游 Tsubasa 采用 PolyForm Noncommercial 许可，仅限个人非商业使用
- 云厂商安全组请放行上述 UDP 端口或端口范围${TS_TCP_PORT:+及 TCP $TS_TCP_PORT}
EOF
	chmod 600 "$INFO_FILE.tmp"
	mv -f "$INFO_FILE.tmp" "$INFO_FILE"

	hr
	cat "$INFO_FILE"
	hr
	info "配置已保存到 $INFO_FILE"
}

# ── 交互选伪装、端口与参数 ────────────────────────────
pick_look_mode() {
	if [ -n "${TSUBASA_LOOK:-}" ]; then
		case "$TSUBASA_LOOK" in
			quic|obfs) TS_LOOK="$TSUBASA_LOOK" ;;
			*) die "TSUBASA_LOOK 只支持 quic 或 obfs" ;;
		esac
	else
		_ldef=1
		[ "$TS_LOOK" = "obfs" ] && _ldef=2
		info "请选择伪装模式："
		info "1. quic 偷站（默认，抗墙最强）：伪装 Chrome HTTP/3，消除 50 包建连特征，陌生探测回落真站"
		info "2. obfs 混淆：纯 UDP 混淆，不依赖外部回落站，适合极低 MTU 线路"
		_lp=$(ask "伪装模式" "$_ldef")
		if [ "$_lp" = "2" ]; then
			TS_LOOK="obfs"
		else
			TS_LOOK="quic"
		fi
	fi

	if [ "$TS_LOOK" = "quic" ]; then
		if [ -n "${TSUBASA_LOOK_SITE:-}" ]; then
			TS_LOOK_SITE="${TSUBASA_LOOK_SITE%:*}"
		else
			_sdef="${TS_LOOK_SITE:-$(pick_default_look_site)}"
			_site=$(ask "回落目标站域名（需支持 HTTP/3 且国内未墙，勿填 Cloudflare 站点，回车用推荐）" "$_sdef")
			TS_LOOK_SITE="${_site%:*}"
		fi
		[ -n "$TS_LOOK_SITE" ] || TS_LOOK_SITE="www.bing.com"
	else
		TS_LOOK_SITE=""
	fi
}

pick_port_and_mode() {
	_old_lo=${1:-0}
	_old_hi=${2:-0}
	_def_port=${3:-}
	[ -n "$_def_port" ] || _def_port=$(free_udp_block 8 "$_old_lo" "$_old_hi")

	if [ -n "${TSUBASA_PORT:-}" ]; then
		_port="$TSUBASA_PORT"
	else
		while :; do
			_port=$(ask "Tsubasa 监听首端口（UDP，回车用随机高位 8 连端口；填 443 则走单端口）" "$_def_port")
			case "$_port" in
				''|*[!0-9]*) warn "请输入 1-65535 的数字"; continue ;;
			esac
			if [ "$_port" -lt 1 ] || [ "$_port" -gt 65535 ]; then
				warn "端口范围是 1-65535"
				continue
			fi
			if udp_port_busy "$_port" "$_old_lo" "$_old_hi"; then
				warn "UDP $_port 已被占用，换一个"
				continue
			fi
			break
		done
	fi

	if [ -n "${TSUBASA_MODE:-}" ]; then
		_mode="$TSUBASA_MODE"
	elif [ -n "$TS_IP4" ] && has_local_ip "$TS_IP4" && [ "$TS_PORT_MODE" != "mapped" ]; then
		_mode="direct"
	else
		_mdef=1
		[ "$TS_PORT_MODE" = "mapped" ] && _mdef=2
		info "请选择服务商给这台机器分配端口的方式"
		info "1. 独享公网 IP，可以自行开放连续 UDP 端口（高位端口自动监听 8 个多路选优）"
		info "2. 服务商映射端口，只能用单个固定端口"
		_pick=$(ask "端口方式" "$_mdef")
		if [ "$_pick" = "2" ]; then
			_mode="mapped"
		else
			_mode="direct"
		fi
	fi

	if [ "$_mode" = "mapped" ]; then
		if [ -n "${TSUBASA_PUB_PORT:-}" ]; then
			_pub="$TSUBASA_PUB_PORT"
		else
			_pdef="$_port"
			[ -n "$TS_PUB_PORT" ] && [ "$_port" = "$_old_lo" ] && _pdef="$TS_PUB_PORT"
			_pub=$(ask "服务商分配的外网 UDP 端口" "$_pdef")
		fi
		_end=0
		info "映射端口模式：Tsubasa 走单端口 UDP ${_port}（外网 ${_pub}）"
	else
		_pub="$_port"
		_end=$(calc_range_end "$_port" "direct" "$_old_lo" "$_old_hi")
		if [ "$_end" = "0" ]; then
			if [ "$_port" -lt 1024 ]; then
				info "低位知名端口 UDP ${_port} 走单端口，避免连带占用 445 等端口"
			else
				warn "端口 ${_port} 后面连续 8 个 UDP 端口有被占用的，退回单端口"
			fi
		fi
	fi

	TS_PORT="$_port"
	TS_PORT_END="$_end"
	TS_PUB_PORT="$_pub"
	TS_PORT_MODE="$_mode"
}

pick_tcp_fallback() {
	_old_tcp=${TS_TCP_PORT:-0}
	if [ -n "${TSUBASA_TCP_PORT+x}" ]; then
		TS_TCP_PORT="$TSUBASA_TCP_PORT"
		TS_TCP_PUB_PORT="${TSUBASA_TCP_PUB_PORT:-$TS_TCP_PORT}"
		return 0
	fi
	# 只有 look=quic 才默认提供免证书偷站 TCP 回退选项；默认不开以免抢占已有网站的 443
	if [ "$TS_LOOK" != "quic" ]; then
		TS_TCP_PORT=""
		TS_TCP_PUB_PORT=""
		return 0
	fi
	_tdef="n"
	[ -n "$TS_TCP_PORT" ] && _tdef="y"
	if ! confirm "顺带开启免证书 TCP 偷站回退端口？（防 UDP 被彻底封死）" "$_tdef"; then
		TS_TCP_PORT=""
		TS_TCP_PUB_PORT=""
		return 0
	fi
	_pdef="${TS_TCP_PORT:-443}"
	if tcp_port_busy "$_pdef" "$_old_tcp" "$_old_tcp"; then
		_pdef=$(rand_num 20000 55000)
	fi
	while :; do
		_tp=$(ask "TCP 回退监听端口" "$_pdef")
		case "$_tp" in
			''|*[!0-9]*) warn "请输入 1-65535 的数字"; continue ;;
		esac
		if [ "$_tp" -lt 1 ] || [ "$_tp" -gt 65535 ]; then
			warn "端口范围是 1-65535"
			continue
		fi
		if tcp_port_busy "$_tp" "$_old_tcp" "$_old_tcp"; then
			warn "TCP $_tp 已被占用，换一个"
			continue
		fi
		TS_TCP_PORT="$_tp"
		if [ "$TS_PORT_MODE" = "mapped" ]; then
			TS_TCP_PUB_PORT=$(ask "TCP 映射外网端口" "$_tp")
		else
			TS_TCP_PUB_PORT="$_tp"
		fi
		break
	done
}

# ── 核心操作 ──────────────────────────────────────────
do_install() {
	load_meta
	if [ -n "$TS_PORT" ] && [ -z "${TSUBASA_FORCE:-}" ]; then
		warn "Tsubasa 已经装过了（当前监听 UDP $(listen_spec | tr -d ':')，伪装 ${TS_LOOK}）"
		confirm "重新安装并覆盖现有配置？" n || return 0
	fi
	hr
	info "安装 Tsubasa 独立服务端（免域名、UDP 抗丢包）"
	info "许可说明：上游 Tsubasa 采用 PolyForm Noncommercial 许可，仅限个人非商业使用"

	ensure_tools
	check_ts_env
	detect_ip
	if [ -z "$TS_IP4" ]; then
		warn "这台机器没有公网 IPv4，Tsubasa 做出口只能访问 IPv6 目标，Yamabiko 默认 DNS 也需要 IPv4"
	fi

	if [ ! -x "$BIN_PATH" ] || [ -n "${TSUBASA_VERSION:-}" ]; then
		install_bin "${TSUBASA_VERSION:-}"
	else
		info "已存在 tsubasa-tun $(ts_version)，跳过下载"
	fi

	_old_lo=${TS_PORT:-0}
	_old_hi=${TS_PORT_END:-0}
	[ "$_old_hi" -lt "$_old_lo" ] && _old_hi=$_old_lo

	# 全新安装默认推荐 quic 偷站
	[ -n "$TS_PORT" ] || TS_LOOK="quic"
	pick_look_mode
	pick_port_and_mode "$_old_lo" "$_old_hi" "${TS_PORT:-}"
	pick_tcp_fallback

	if [ -n "${TSUBASA_MAX_RATE+x}" ]; then
		TS_MAX_RATE="$TSUBASA_MAX_RATE"
	fi
	if [ -n "${TSUBASA_TAIL_REPAIR+x}" ]; then
		case "$TSUBASA_TAIL_REPAIR" in
			0|off|OFF|false|FALSE|no|NO) TS_TAIL_REPAIR="0" ;;
			*) TS_TAIL_REPAIR="1" ;;
		esac
	fi
	if [ -n "${TSUBASA_PASSWORD:-}" ]; then
		TS_PASSWORD="$TSUBASA_PASSWORD"
	else
		TS_PASSWORD=$(rand_pass)
	fi
	[ -n "$TS_TUN_ADDR" ] || TS_TUN_ADDR=$(pick_tun_addr)

	if [ "$TS_PORT_END" -gt "$TS_PORT" ]; then
		fw_open_udp "${TS_PORT}:${TS_PORT_END}"
	else
		fw_open_udp "$TS_PORT"
	fi
	[ -n "$TS_TCP_PORT" ] && fw_open_tcp "$TS_TCP_PORT"

	install_self
	apply_service
	ok "Tsubasa 安装完成"
	show_info
}

do_change_port() {
	load_meta
	[ -n "$TS_PORT" ] || { warn "还没安装 Tsubasa"; return 0; }
	_old_lo=$TS_PORT
	_old_hi=$TS_PORT_END
	[ "$_old_hi" -lt "$_old_lo" ] && _old_hi=$_old_lo

	pick_port_and_mode "$_old_lo" "$_old_hi" "$TS_PORT"
	pick_tcp_fallback
	if [ "$TS_PORT_END" -gt "$TS_PORT" ]; then
		fw_open_udp "${TS_PORT}:${TS_PORT_END}"
	else
		fw_open_udp "$TS_PORT"
	fi
	[ -n "$TS_TCP_PORT" ] && fw_open_tcp "$TS_TCP_PORT"
	apply_service
	ok "端口已更新为 UDP $(listen_spec | tr -d ':')${TS_TCP_PORT:+，TCP $TS_TCP_PORT}"
	show_info
}

do_tune_mode() {
	load_meta
	[ -n "$TS_PORT" ] || { warn "还没安装 Tsubasa"; return 0; }
	pick_look_mode
	pick_tcp_fallback
	if [ -n "${TSUBASA_MAX_RATE+x}" ]; then
		TS_MAX_RATE="$TSUBASA_MAX_RATE"
	else
		info "服务端出口限速：小口子限速小鸡填如 100M 可防打爆丢包，大口子机直接回车不限（填 0 清空）"
		_mr=$(ask "出口限速 max-rate" "$TS_MAX_RATE")
		[ "$_mr" = "0" ] && _mr=""
		TS_MAX_RATE="$_mr"
	fi
	if [ -n "${TSUBASA_TAIL_REPAIR+x}" ]; then
		case "$TSUBASA_TAIL_REPAIR" in
			0|off|OFF|false|FALSE|no|NO) TS_TAIL_REPAIR="0" ;;
			*) TS_TAIL_REPAIR="1" ;;
		esac
	else
		_tr_def="y"
		[ "$TS_TAIL_REPAIR" = "0" ] && _tr_def="n"
		info "尾包修复 tail-repair：开启更稳更低尾延迟，关闭可砍掉近两成中小包冗余流量（312.25+ 支持）"
		if confirm "开启尾包修复 tail-repair？" "$_tr_def"; then
			TS_TAIL_REPAIR="1"
		else
			TS_TAIL_REPAIR="0"
		fi
	fi
	[ -n "$TS_TCP_PORT" ] && fw_open_tcp "$TS_TCP_PORT"
	apply_service
	ok "伪装模式、限速与尾包修复设置已更新"
	show_info
}

do_tail_repair() {
	load_meta
	[ -n "$TS_PORT" ] || { warn "还没安装 Tsubasa"; return 0; }
	_arg=${1:-}
	case "$_arg" in
		on|ON|1|true|TRUE|enable) TS_TAIL_REPAIR="1" ;;
		off|OFF|0|false|FALSE|disable) TS_TAIL_REPAIR="0" ;;
		toggle)
			if [ "$TS_TAIL_REPAIR" = "0" ]; then TS_TAIL_REPAIR="1"; else TS_TAIL_REPAIR="0"; fi
			;;
		"")
			_cur_txt="开启"
			[ "$TS_TAIL_REPAIR" = "0" ] && _cur_txt="关闭"
			info "当前尾包修复（tail-repair）：${_cur_txt}"
			info "开启：网页尾延迟更低，抗丢包更强；关闭：中小请求流量可省近两成"
			_tr_def="n"
			[ "$TS_TAIL_REPAIR" = "0" ] && _tr_def="y"
			if confirm "是否切换为$([ "$TS_TAIL_REPAIR" = "0" ] && printf '开启' || printf '关闭')？" "$_tr_def"; then
				if [ "$TS_TAIL_REPAIR" = "0" ]; then TS_TAIL_REPAIR="1"; else TS_TAIL_REPAIR="0"; fi
			else
				return 0
			fi
			;;
		*)
			die "用法：tsb tail-repair [on|off|toggle]"
			;;
	esac
	apply_service
	if [ "$TS_TAIL_REPAIR" = "0" ]; then
		ok "尾包修复（tail-repair）已关闭，已进入省流量模式"
	else
		ok "尾包修复（tail-repair）已开启"
	fi
}

ensure_route_helper() {
	if [ -n "${TSUBASA_ROUTE_BIN:-}" ] && [ -x "$TSUBASA_ROUTE_BIN" ]; then
		mkdir -p "$(dirname "$ROUTE_BIN")"
		cp -f "$TSUBASA_ROUTE_BIN" "$ROUTE_BIN.tmp"
		chmod 755 "$ROUTE_BIN.tmp"
		mv -f "$ROUTE_BIN.tmp" "$ROUTE_BIN"
		return 0
	fi
	if [ -x "$ROUTE_BIN" ] && [ -z "${TSUBASA_ROUTE_UPDATE:-}" ]; then
		return 0
	fi
	ensure_tools
	_url="${RELEASE_BASE}/tsb-linux-${ARCH}"
	info "下载服务端分流管理组件 tsb-linux-${ARCH}..."
	mkdir -p "$(dirname "$ROUTE_BIN")"
	if ! http_download "$_url" "$ROUTE_BIN.tmp"; then
		rm -f "$ROUTE_BIN.tmp"
		die "下载分流组件失败：$_url"
	fi
	chmod 755 "$ROUTE_BIN.tmp"
	mv -f "$ROUTE_BIN.tmp" "$ROUTE_BIN"
	ok "分流管理组件已就绪"
}

do_route() {
	ensure_route_helper
	"$ROUTE_BIN" server-route "$@"
}

do_reset_password() {
	load_meta
	[ -n "$TS_PORT" ] || { warn "还没安装 Tsubasa"; return 0; }
	TS_PASSWORD=$(rand_pass)
	apply_service
	ok "密码已重置，旧配置作废"
	show_info
}

do_update() {
	ensure_tools
	_cur=$(ts_version)
	_latest=$(gh_latest "$TS_REPO")
	[ -n "$_latest" ] || { warn "拿不到最新版本号"; return 1; }
	if [ "$_cur" = "$_latest" ]; then
		confirm "tsubasa-tun 已经是最新 ${_cur}，还要重装？" n || return 0
	fi
	install_bin "$_latest"
	load_meta
	if [ -n "$TS_PORT" ]; then
		svc_do restart || true
		sleep 2
		if ! svc_active; then
			warn "新版本跑不起来，回退到 ${_cur}"
			if [ -f "$BIN_PATH.old" ]; then
				mv -f "$BIN_PATH.old" "$BIN_PATH"
				svc_do restart || true
			fi
			return 1
		fi
	fi
	rm -f "$BIN_PATH.old"
	if [ -x "$ROUTE_BIN" ]; then
		TSUBASA_ROUTE_UPDATE=1 ensure_route_helper || true
	fi
	ok "tsubasa-tun 已更新到 $_latest"
}

do_uninstall() {
	if [ -z "${TSUBASA_YES:-}" ]; then
		confirm "确定彻底卸载 Tsubasa，删掉服务、分流组件、配置、二进制和防火墙标记规则？" n || return 0
	fi
	if [ -x "$ROUTE_BIN" ]; then
		"$ROUTE_BIN" server-route uninstall || true
	fi
	rm -f "$ROUTE_BIN" "$ROUTE_BIN.tmp" "/usr/local/libexec/tsubasa-sb" "/usr/local/libexec/tsubasa-sb.old"
	svc_disable
	rm -f "/etc/systemd/system/${SVC_NAME}.service" "/etc/init.d/${SVC_NAME}" "/var/log/${SVC_NAME}.log"
	if [ "$INIT_SYS" = "systemd" ]; then
		systemctl daemon-reload >/dev/null 2>&1 || true
	fi
	fw_cleanup
	rm -rf "$CONF_DIR"
	rm -f "$BIN_PATH" "$BIN_PATH.old" "$CTL_PATH"
	ok "Tsubasa 已彻底卸载"
}

do_svc_menu() {
	info "1. 重启   2. 停止   3. 启动   4. 查看最近日志   5. 实时日志（Ctrl+C 退出）"
	_c=$(ask "请选择" "1")
	case "$_c" in
		1) svc_do restart && ok "已重启" ;;
		2) svc_do stop && ok "已停止" ;;
		3) svc_do start && ok "已启动" ;;
		4) svc_log 80 0 ;;
		5) svc_log 30 1 ;;
	esac
}

status_line() {
	load_meta
	_ver=$(ts_version)
	[ -n "$_ver" ] || _ver="未装"
	if svc_active; then
		_st="运行中"
	else
		_st="未运行"
	fi
	printf '  tsubasa-tun: %s   状态: %s\n' "$_ver" "$_st"
	if [ -n "$TS_PORT" ]; then
		_m="$TS_LOOK"
		[ "$TS_LOOK" = "quic" ] && _m="quic (${TS_LOOK_SITE})"
		_tr_st="开启"
		[ "$TS_TAIL_REPAIR" = "0" ] && _tr_st="关闭（省流量）"
		printf '  伪装: %s   监听: UDP %s%s\n' "$_m" "$(listen_spec | tr -d ':')" "${TS_TCP_PORT:+ + TCP $TS_TCP_PORT}"
		printf '  外网端口: %s   网段: %s   限速: %s   尾包修复: %s\n' "$TS_PUB_PORT" "$TS_TUN_ADDR" "${TS_MAX_RATE:-不限}" "$_tr_st"
	fi
	if [ -x "$ROUTE_BIN" ]; then
		_rt_st=$("$ROUTE_BIN" server-route status-line 2>/dev/null || printf '关闭')
		printf '  出站分流: %s\n' "$_rt_st"
	else
		printf '  出站分流: 关闭（未配置，零额外开销）\n'
	fi
}

menu() {
	while :; do
		printf '\n════════════ Tsubasa 管理脚本 ════════════\n'
		status_line
		cat <<'EOF'
────────────────────────────────────────────
  1. 安装 / 重新安装 Tsubasa
  2. 查看分享链接与 Yamabiko 配置
  3. 修改端口
  4. 切换伪装模式、限速与尾包修复
  5. 服务端出站分流（WARP / 落地代理 / 规则 / 开关）
  6. 开关尾包修复（tail-repair，关闭可省流量）
  7. 重置密码
  8. 更新 tsubasa-tun
  9. 服务：重启 / 停止 / 启动 / 日志
  10. 彻底卸载
  0. 退出
EOF
		_pick=$(ask "请选择" "")
		case "$_pick" in
			1) do_install ;;
			2) show_info ;;
			3) do_change_port ;;
			4) do_tune_mode ;;
			5) do_route ;;
			6) do_tail_repair ;;
			7) do_reset_password ;;
			8) do_update ;;
			9) do_svc_menu ;;
			10) do_uninstall; exit 0 ;;
			0|q) exit 0 ;;
			*) continue ;;
		esac
		pause
	done
}

usage() {
	cat <<'EOF'
Tsubasa 独立一键安装与管理脚本
用法：
  tsb                        打开管理菜单
  tsb install                安装 Tsubasa 服务端
  tsb info                   查看分享链接与 Yamabiko 配置
  tsb port                   修改监听端口
  tsb mode                   切换伪装模式、限速与尾包修复
  tsb tail-repair [on|off]   一键开启 / 关闭尾包修复（关闭省中小包流量）
  tsb route [子命令]         服务端出站分流（on|off|status|warp|out|rule|final）
  tsb reset                  重置密码
  tsb update                 更新 tsubasa-tun 与分流组件
  tsb restart|stop|start|log
  tsb uninstall              彻底卸载

非交互环境变量（配合 install 使用）：
  TSUBASA_LOOK=quic|obfs     伪装模式（默认 quic 偷站）
  TSUBASA_LOOK_SITE=域名     quic 偷站回落目标，默认从实测池随机抽
  TSUBASA_PORT=25000         监听首端口（高位自动 8 连，443 等低位自动单端口）
  TSUBASA_MODE=direct|mapped 独享公网或映射单端口
  TSUBASA_PUB_PORT=35000     mapped 模式下的外网 UDP 端口
  TSUBASA_TCP_PORT=443       可选：免证书 TCP 偷站回退端口（留空关闭）
  TSUBASA_MAX_RATE=100M      可选：服务端出口限速（小口子小鸡建议设置）
  TSUBASA_TAIL_REPAIR=1|0    尾包修复开关（默认 1 开，填 0 关省流量）
  TSUBASA_PASSWORD=...       自定义密码
  TSUBASA_FORCE=1            已安装时直接覆盖
  TSUBASA_YES=1              卸载时跳过确认
EOF
}

main() {
	case "${1:-}" in
		-h|--help|help) usage; exit 0 ;;
	esac
	need_root
	init_tty
	detect_env

	case "${1:-}" in
		"") menu ;;
		install) do_install ;;
		info|links) show_info ;;
		port) do_change_port ;;
		mode|tune) do_tune_mode ;;
		tail-repair|tailrepair|tr) shift; do_tail_repair "$@" ;;
		route) shift; do_route "$@" ;;
		reset) do_reset_password ;;
		update) do_update ;;
		restart|stop|start) svc_do "$1" && ok "已执行 $1" ;;
		log) svc_log 100 0 ;;
		uninstall) do_uninstall ;;
		*) usage; exit 1 ;;
	esac
}

main "$@"
