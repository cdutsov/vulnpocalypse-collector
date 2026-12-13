#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Vulnpocalypse collector installer. Read it before you run it; it prints every file it
# writes and every command it runs.
#
#   sudo sh install.sh [--name NAME] [--paths "/srv/app /opt/tool"]
#                      [--images all|none|"img1 img2"] [--mode docker|binary]
#                      [--yes | --no-send]
#   sudo sh install.sh --update          fetch the latest installer and use the key and
#                                        settings of the installed collector
#   sudo sh install.sh --uninstall       remove everything this script made
#   sh install.sh --user [...]           install for your user, without root (below)
#
# On a terminal, install.sh signs in with your account: it prints a link, you
# log in and confirm the code shown, and the collector gets its own key.
# Without a terminal: a key from the Keys page of the dashboard with
# --key-file FILE, --key - (the key on standard input) or the environment
# variable VULNPOCALYPSE_KEY. The key does not go on the command line, where
# sudo logs it and ps shows it.
#
# The collector matches the packages of this server against the known
# vulnerabilities of its Linux releases and package types, which it downloads
# from the service. The package lists stay on this server. The findings are
# sealed to the report key of your account, which opens only in your browser
# after you log in. The service reads their counts by severity.
#
# What it does:
#  1. checks that it runs as root on Linux (amd64 or arm64)
#  2. Docker mode when Docker runs: pulls the collector image by its digest (Docker
#     checks the content against it). Binary mode otherwise: downloads the
#     collector and Trivy, checks their SHA-256 sums (below), and adds the system
#     user vulnpocalypse, which runs the steps that read images and send
#  3. writes /etc/vulnpocalypse/collector.conf (mode 600), /etc/vulnpocalypse/server-id,
#     /usr/local/lib/vulnpocalypse/run.sh and /var/lib/vulnpocalypse/
#  4. scans once for the first report. On a terminal it shows a summary and
#     asks before sending the same scan over HTTPS. --yes sends without
#     asking, --no-send leaves the upload to the daily run.
#  5. starts a systemd timer once a day at a random time (or writes a cron line)
#
# --update reads the key and the settings from /etc/vulnpocalypse/collector.conf (an
# option given with it wins) and keeps the time of the daily run. It fetches
# the latest installer from the release site over HTTPS. With --from, it uses
# this installer's pinned version and the supplied downloads. The update removes
# the old image in Docker mode and sends a report (--no-send leaves it to the daily run).
#
# --user installs for the user who runs it, without root and without sudo:
# binary mode, the files below the home directory (~/.local/share/vulnpocalypse,
# ~/.config/vulnpocalypse, ~/.local/state/vulnpocalypse) and a line in the
# crontab of the user. The checks that need root (effective SSH settings,
# firewall rules, /etc/shadow, sudoers, the programs that run) report unknown;
# Docker images are scanned when the user may use Docker. --update and
# --uninstall need --user as well.
#
# Before 0.3.0 the collector was named vulnpocalypse-agent: its settings were in
# /etc/vulnpocalypse/agent.conf and its timer was vulnpocalypse-agent.timer. An
# install or --update over it takes the settings and the time from there, then
# removes those files; --uninstall removes them too.
set -eu

VERSION=0.6.2
URL=https://vulnpocalypse.invalid                    # the service; the site fills it in
DOWNLOAD=https://vulnpocalypse.invalid/dl/collector      # where the collector binaries are served
INSTALLER_URL=${URL%/}/install.sh
# Docker mode: the image by its digest (collector/build.sh writes it; registry.invalid is a placeholder)
IMAGE=ghcr.io/cdutsov/vulnpocalypse/collector:0.6.2@sha256:3636951d076a764c7821dcf97ec5a4aee1635acd5f5a385b0848e8957a661854
COLLECTOR_SHA256_amd64=82ae621560cfa579fd0601cbb85128f8569420219da003ac7eefbe119ca3015c
COLLECTOR_SHA256_arm64=0df084e594ae83a604a1fc2265f5f19b0b1c29842e95385b7aabb65eb2e9018a
TRIVY_VERSION=0.76.2                               # from github.com/aquasecurity/trivy releases
TRIVY_SHA256_amd64=bc0fc726e017b8927a62b2d3531d7a84ee01769daf5c99ed866dced54089fdbf
TRIVY_SHA256_arm64=ab9d51f86e6a5fb936f605faff6b593ac51bc378fff4d3e8b9d58358b9c367c3

LIB=/usr/local/lib/vulnpocalypse
CONF_DIR=/etc/vulnpocalypse
STATE=/var/lib/vulnpocalypse
UNIT=/etc/systemd/system/vulnpocalypse-collector
CRON_D=/etc/cron.d/vulnpocalypse-collector
CRONTAB=/etc/crontabs/root
SYSUSER=vulnpocalypse
# the names before 0.3.0
OLD_UNIT=/etc/systemd/system/vulnpocalypse-agent
OLD_CRON_D=/etc/cron.d/vulnpocalypse-agent
OLD_CONF=$CONF_DIR/agent.conf

# Colors and a spinner for a person at a terminal; plain text without a
# terminal, with NO_COLOR, TERM=dumb or VULNPOCALYPSE_COLOR=0. run.sh gets the
# choice through VULNPOCALYPSE_COLOR.
UI=""
case ${VULNPOCALYPSE_COLOR:-} in
0 | never) ;;
1 | always | ascii) UI=1 ;;
*) if [ -t 1 ] && [ -t 2 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ]; then UI=1; fi ;;
esac
BOLD="" DIM="" RED="" GREEN="" CYAN="" OFF="" OK="" NOK="" FRAMES="" E=""
if [ -n "$UI" ]; then
	E=$(printf '\033')
	BOLD="${E}[1m" DIM="${E}[2m" RED="${E}[1;31m" GREEN="${E}[32m" CYAN="${E}[36m" OFF="${E}[0m"
	# Unicode signs, or ASCII when the locale is not UTF-8 or on the Linux console
	case ${LC_ALL:-${LC_CTYPE:-${LANG:-}}} in *[Uu][Tt][Ff]-8* | *[Uu][Tt][Ff]8* | "") ascii="" ;; *) ascii=1 ;; esac
	if [ "${TERM:-}" = linux ] || [ "${VULNPOCALYPSE_COLOR:-}" = ascii ]; then ascii=1; fi
	if [ -n "$ascii" ]; then
		OK='ok ' NOK='x ' FRAMES='- \ | /' VULNPOCALYPSE_COLOR=ascii
	else
		OK='✓ ' NOK='✗ ' FRAMES='⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏' VULNPOCALYPSE_COLOR=1
	fi
else
	VULNPOCALYPSE_COLOR=0
fi
export VULNPOCALYPSE_COLOR

say() { printf '%s\n' "$*"; }
die() { printf '%sinstall.sh: %s%s\n' "$RED" "$*" "$OFF" >&2; exit 1; }
run() { printf '%s+ %s%s\n' "$DIM" "$*" "$OFF"; "$@"; }
# write FILE MODE: the text on stdin becomes FILE
write() { printf '%s+ write %s (mode %s)%s\n' "$DIM" "$1" "$2" "$OFF"; (umask 077 && cat >"$1"); chmod "$2" "$1"; }
# ok TEXT: a line that says a step went well
ok() { printf '  %s%s%s%s\n' "$GREEN" "$OK" "$OFF" "$*"; }
# bold TEXT, hint TEXT COMMAND: text in bold; text with a command to type
bold() { printf '%s%s%s\n' "$BOLD" "$*" "$OFF"; }
hint() { printf '%s%s%s%s\n' "$1" "$CYAN" "$2" "$OFF"; }
# spin LABEL: a turning sign and the seconds so far on stderr, until it is
# killed; it ends by itself when install.sh is gone
spin() {
	sp_t0=$(date +%s)
	printf '%s' "${E}[?25l" >&2
	while kill -0 $$ 2>/dev/null; do
		for f in $FRAMES; do
			printf '\r  %s%s%s %s %s%ss%s%s' "$CYAN" "$f" "$OFF" "$1" "$DIM" $(($(date +%s) - sp_t0)) "$OFF" "${E}[K" >&2
			sleep 0.1 2>/dev/null || sleep 1
		done
	done
	printf '\r%s%s' "${E}[K" "${E}[?25h" >&2
}
# run_step LABEL CMD...: as run; on a terminal the spinner shows LABEL while
# CMD runs, and the output of CMD is shown only when it fails
run_step() {
	rs_label=$1
	shift
	if [ -z "$UI" ]; then
		run "$@"
		return
	fi
	printf '%s+ %s%s\n' "$DIM" "$*" "$OFF"
	spin "$rs_label" &
	rs_pid=$!
	"$@" >"$tmp/step.log" 2>&1 && rs_rc=0 || rs_rc=$?
	kill "$rs_pid" 2>/dev/null || true
	wait "$rs_pid" 2>/dev/null || true
	printf '\r%s%s' "${E}[K" "${E}[?25h" >&2
	if [ "$rs_rc" != 0 ]; then
		printf '  %s%s%s%s\n' "$RED" "$NOK" "$rs_label" "$OFF" >&2
		cat "$tmp/step.log" >&2
	fi
	return "$rs_rc"
}
has() { command -v "$1" >/dev/null 2>&1; }
# a number from 0 to 65535 from /dev/urandom
random() { od -An -N2 -tu2 /dev/urandom | tr -d ' \n'; }

KEY=${VULNPOCALYPSE_KEY:-} KEY_FROM="" NAME="" PATHS="" IMAGES="" EXCLUDE_IMAGES="" MODE="" YES="" NOSEND="" UNINSTALL="" UPDATE="" FROM=""
URL_SET="" PATHS_SET="" DOWNLOADED="" SIGN_IN="" USER_MODE=""
parse_options() {
	while [ $# -gt 0 ]; do
		case $1 in
		--key) [ "${2:-}" = - ] || die "the key does not go on the command line (sudo logs it): leave --key out and paste it when asked, or use --key-file FILE or --key - (standard input)"
			KEY_FROM=stdin; shift ;;
		--key-file) KEY_FROM=${2:?--key-file needs a file}; shift ;;
		--url) URL=$2 URL_SET=1; shift ;;
		--name) NAME=$2; shift ;;
		--paths) PATHS=$2 PATHS_SET=1; shift ;;
		--images) IMAGES=$2; shift ;;
		--mode) MODE=$2; shift ;;
		--from) FROM=$2; shift ;; # a directory with the downloads, for servers without internet access
		--yes) YES=1 ;;
		--no-send) NOSEND=1 ;;
		--uninstall) UNINSTALL=1 ;;
		--update) UPDATE=1 ;;
		--use-downloaded-installer) DOWNLOADED=1 ;; # the installer fetched by --update
		--user) USER_MODE=1 ;;
		*) die "unknown option $1 (see the comments at the top of this file)" ;;
		esac
		shift
	done
}
parse_options "$@"

# SUDO: the prefix of the commands this script suggests
SUDO="sudo "
if [ -n "$USER_MODE" ]; then
	[ "$(id -u)" != 0 ] || die "--user is for an ordinary user; as root, leave it out"
	[ -n "${HOME:-}" ] && [ -d "$HOME" ] || die "--user needs a home directory (HOME)"
	[ -z "$MODE" ] || [ "$MODE" = binary ] || die "--user installs in binary mode only"
	MODE=binary SUDO=""
	LIB=${XDG_DATA_HOME:-$HOME/.local/share}/vulnpocalypse
	CONF_DIR=${XDG_CONFIG_HOME:-$HOME/.config}/vulnpocalypse
	STATE=${XDG_STATE_HOME:-$HOME/.local/state}/vulnpocalypse
	OLD_CONF=$CONF_DIR/agent.conf
	# no system files: no timer, no cron.d, no system user
	UNIT=/nonexistent/vulnpocalypse-collector CRON_D=/nonexistent/vulnpocalypse-collector CRONTAB=/nonexistent/crontab
	OLD_UNIT=/nonexistent/vulnpocalypse-agent OLD_CRON_D=/nonexistent/vulnpocalypse-agent
else
	[ "$(id -u)" = 0 ] || die "run it as root (sudo sh install.sh ...), or for your user without root: sh install.sh --user"
fi
[ "$(uname -s)" = Linux ] || die "the collector runs on Linux only"

# the crontab line of an install with --user
user_cron_line() { crontab -l 2>/dev/null | grep '# vulnpocalypse-collector$' | head -n 1; }
drop_user_cron() {
	if has crontab && [ -n "$(user_cron_line)" ]; then
		say "+ remove the vulnpocalypse-collector line from your crontab"
		{ crontab -l 2>/dev/null | grep -v '# vulnpocalypse-collector$' || true; } | crontab -
	fi
}

# drop_cron_line: removes the line of the collector (and the one of the
# collector before 0.3.0) from the busybox crontab
drop_cron_line() {
	grep -v -e '# vulnpocalypse-collector$' -e '# vulnpocalypse-agent$' "$CRONTAB" >"$CRONTAB.new" || true
	cat "$CRONTAB.new" >"$CRONTAB" && rm -f "$CRONTAB.new"
}
# drop_old_names: removes the timer or cron line, the binary and the settings
# file of a collector before 0.3.0 (vulnpocalypse-agent)
drop_old_names() {
	if [ -f "$OLD_UNIT.timer" ] || [ -f "$OLD_UNIT.service" ]; then
		run systemctl disable --now vulnpocalypse-agent.timer || true
		run rm -f "$OLD_UNIT.timer" "$OLD_UNIT.service"
		run systemctl daemon-reload || true
	fi
	if [ -f "$OLD_CRON_D" ]; then run rm -f "$OLD_CRON_D"; fi
	if [ -f "$CRONTAB" ] && grep -q '# vulnpocalypse-agent$' "$CRONTAB"; then
		say "+ remove the vulnpocalypse-agent line from $CRONTAB"
		grep -v '# vulnpocalypse-agent$' "$CRONTAB" >"$CRONTAB.new" || true
		cat "$CRONTAB.new" >"$CRONTAB" && rm -f "$CRONTAB.new"
	fi
	if [ -f "$LIB/vulnpocalypse-agent" ]; then run rm -f "$LIB/vulnpocalypse-agent"; fi
	if [ -f "$OLD_CONF" ]; then run rm -f "$OLD_CONF"; fi
	return 0
}
# installed_image: the image named in the installed run.sh, if there is one
installed_image() {
	[ -r "$LIB/run.sh" ] || return 0
	sed -n 's/^IMAGE=\${VULNPOCALYPSE_IMAGE:-\(.*\)}$/\1/p' "$LIB/run.sh" | head -n 1
}

uninstall() {
	bold "Removing the Vulnpocalypse collector:"
	if [ -n "$USER_MODE" ]; then
		drop_user_cron
		for d in "$LIB" "$CONF_DIR" "$STATE"; do [ -e "$d" ] && run rm -rf "$d"; done
		ok "The collector is removed. To erase its data on our side, delete the server in the dashboard."
		return 0
	fi
	if [ -f "$UNIT.timer" ]; then
		run systemctl disable --now vulnpocalypse-collector.timer || true
		run rm -f "$UNIT.timer" "$UNIT.service"
		run systemctl daemon-reload || true
	fi
	[ -f "$CRON_D" ] && run rm -f "$CRON_D"
	if [ -f "$CRONTAB" ] && grep -q '# vulnpocalypse-collector$' "$CRONTAB"; then
		say "+ remove the vulnpocalypse-collector line from $CRONTAB"
		drop_cron_line
	fi
	drop_old_names
	installed=$(installed_image)
	for d in "$LIB" "$CONF_DIR" "$STATE"; do [ -e "$d" ] && run rm -rf "$d"; done
	if id "$SYSUSER" >/dev/null 2>&1; then
		if has userdel; then run userdel "$SYSUSER" || true; else run deluser "$SYSUSER" || true; fi
		if grep -q "^$SYSUSER:" /etc/group && has delgroup; then run delgroup "$SYSUSER" || true; fi
	fi
	for i in $IMAGE $installed; do
		if has docker && docker image inspect "$i" >/dev/null 2>&1; then run docker rmi "$i" || true; fi
	done
	ok "The collector is removed. To erase its data on our side, delete the server in the dashboard."
}
if [ -n "$UNINSTALL" ]; then uninstall; exit 0; fi

# Keep the release site from this script. The upload URL may be set separately.
refresh_installer() (
	case $INSTALLER_URL in https://*) ;; *) die "the installer URL must use HTTPS" ;; esac
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	if has curl; then
		run_step "Downloading the latest installer" curl --disable -fsSL --proto =https --max-redirs 0 \
			--max-time 60 -H 'Cache-Control: no-cache' -o "$tmp/install.sh" "$INSTALLER_URL"
	elif has wget && wget --help 2>&1 | grep -q -- '--max-redirect'; then
		run_step "Downloading the latest installer" wget --no-config -q --https-only --max-redirect=0 \
			--timeout=30 --tries=2 --header='Cache-Control: no-cache' -O "$tmp/install.sh" "$INSTALLER_URL"
	else
		die "curl or GNU wget is needed for an online update"
	fi
	grep -Eq '^VERSION=[0-9]+\.[0-9]+\.[0-9]+$' "$tmp/install.sh" && sh -n "$tmp/install.sh" ||
		die "the release site did not return a collector installer"
	sh "$tmp/install.sh" --use-downloaded-installer "$@"
)

# --update: what is not given as an option comes from the installed
# collector.conf, or from agent.conf of a collector before 0.3.0
OLD_IMAGE="" OLD_VERSION=""
if [ -n "$UPDATE" ]; then
	SETTINGS=$CONF_DIR/collector.conf
	[ -r "$SETTINGS" ] || SETTINGS=$OLD_CONF
	[ -r "$SETTINGS" ] || die "--update: $CONF_DIR/collector.conf is missing; install the collector first (${SUDO}sh install.sh${USER_MODE:+ --user})"
	if [ -z "$FROM" ] && [ -z "$DOWNLOADED" ]; then
		refresh_installer "$@"
		exit 0
	fi
	# setting NAME: the value of NAME= in the settings file (the file is not run)
	setting() { sed -n "s/^$1=//p" "$SETTINGS" | tail -n 1; }
	[ -n "$KEY" ] || [ -n "$KEY_FROM" ] || KEY=$(setting KEY)
	[ -n "$URL_SET" ] || [ -z "$(setting URL)" ] || URL=$(setting URL)
	[ -n "$NAME" ] || NAME=$(setting NAME)
	[ -n "$PATHS_SET" ] || PATHS=$(setting PATHS)
	[ -n "$IMAGES" ] || IMAGES=$(setting IMAGES)
	[ -n "$MODE" ] || MODE=$(setting MODE)
	EXCLUDE_IMAGES=$(setting EXCLUDE_IMAGES)
	OLD_IMAGE=$(installed_image)
	OLD_VERSION=$(printf %s "$OLD_IMAGE" | sed -n 's/.*:\([0-9][0-9a-z.-]*\)@sha256:.*/\1/p')
fi
[ -n "$IMAGES" ] || IMAGES=all

# the key: from a file, standard input, VULNPOCALYPSE_KEY, or on a terminal
# from the sign-in once the collector is downloaded
if [ "$KEY_FROM" = stdin ]; then
	IFS= read -r KEY || [ -n "$KEY" ] || die "--key -: standard input is empty"
elif [ -n "$KEY_FROM" ]; then
	[ -r "$KEY_FROM" ] || die "--key-file: cannot read $KEY_FROM"
	KEY=$(head -n 1 "$KEY_FROM")
elif [ -z "$KEY" ] && [ -t 0 ]; then
	SIGN_IN=1
fi
KEY=$(printf %s "$KEY" | tr -d '\r\n ')
[ -n "$KEY" ] || [ -n "$SIGN_IN" ] || die "the collector key is missing: run this again on a terminal to sign in, or create a key on the Keys page of the dashboard and use --key-file FILE, --key - or VULNPOCALYPSE_KEY"
case $KEY in *[!A-Za-z0-9_-]*) die "the key has characters other than letters, digits, _ and -" ;; esac
case $(uname -m) in
x86_64 | amd64) ARCH=amd64 ;;
aarch64 | arm64) ARCH=arm64 ;;
*) die "the architecture $(uname -m) is not supported (amd64 and arm64 are)" ;;
esac
for tool in sed awk mktemp od; do has $tool || die "$tool is missing"; done

# the server name in the dashboard: asked on a terminal (the host name is the
# suggestion); without a terminal server-<6 random hex digits>, so the host
# name is sent only when you choose it
if [ -z "$NAME" ] && [ -t 0 ]; then
	host=$(uname -n)
	printf '%sServer name in the dashboard [%s]:%s ' "$BOLD" "$host" "$OFF"
	IFS= read -r NAME || true
	[ -n "$NAME" ] || NAME=$host
fi
[ -n "$NAME" ] || NAME=server-$(od -An -N3 -tx1 /dev/urandom | tr -d ' \n')
# one line each in collector.conf
NAME=$(printf %s "$NAME" | tr -d '\r\n') PATHS=$(printf %s "$PATHS" | tr -d '\r\n') IMAGES=$(printf %s "$IMAGES" | tr -d '\r\n')
EXCLUDE_IMAGES=$(printf %s "$EXCLUDE_IMAGES" | tr -d '\r\n')

if [ -z "$MODE" ]; then
	if has docker && docker info >/dev/null 2>&1; then MODE=docker; else MODE=binary; fi
fi
if [ -n "$UPDATE" ]; then
	bold "Updating the Vulnpocalypse collector ${OLD_VERSION:+from $OLD_VERSION }to $VERSION in $MODE mode (\"$NAME\")."
else
	bold "Installing the Vulnpocalypse collector $VERSION in $MODE mode as \"$NAME\"."
fi
# the downloads and the output of run_step
tmp=$(mktemp -d) && trap 'rm -rf "$tmp"' EXIT

# fetch NAME URL SHA256: copy from --from or download, then check the sum
fetch() {
	if [ -n "$FROM" ]; then
		run cp "$FROM/$1" "$tmp/$1"
	elif has curl; then
		run_step "Downloading $1" curl -fsSL --proto =https -o "$tmp/$1" "$2"
	elif has wget; then
		run_step "Downloading $1" wget -q --https-only -O "$tmp/$1" "$2"
	else
		die "curl or wget is needed to download $2"
	fi
	got=$(sha256sum "$tmp/$1" | awk '{ print $1 }')
	[ "$got" = "$3" ] || die "$1: SHA-256 is $got, expected $3; nothing was installed"
	ok "SHA-256 of $1 is correct ($3)"
}

# Docker mode: the image by digest. Binary mode: the collector and Trivy, checked
# before anything is installed, and the user of the unprivileged steps.
if [ "$MODE" = docker ]; then
	printf %s "$IMAGE" | grep -Eq '@sha256:[0-9a-f]{64}$' || die "the image $IMAGE is not pinned by its digest; nothing was installed"
	run_step "Pulling the collector image" docker pull "$IMAGE"
	ok "pulled by its digest ${IMAGE#*@}; Docker checks the content against it"
else
	has sha256sum || die "sha256sum is missing"
	collector=vulnpocalypse-collector-$VERSION-linux-$ARCH
	if [ "$ARCH" = arm64 ]; then
		collector_sum=$COLLECTOR_SHA256_arm64 trivy_sum=$TRIVY_SHA256_arm64 tgz=trivy_${TRIVY_VERSION}_Linux-ARM64.tar.gz
	else
		collector_sum=$COLLECTOR_SHA256_amd64 trivy_sum=$TRIVY_SHA256_amd64 tgz=trivy_${TRIVY_VERSION}_Linux-64bit.tar.gz
	fi
	fetch "$collector" "$DOWNLOAD/$VERSION/$collector" "$collector_sum"
	fetch "$tgz" "https://github.com/aquasecurity/trivy/releases/download/v$TRIVY_VERSION/$tgz" "$trivy_sum"
	run tar -xzf "$tmp/$tgz" -C "$tmp" trivy
	run mkdir -p "$LIB"
	run install -m 755 "$tmp/$collector" "$LIB/vulnpocalypse-collector"
	run install -m 755 "$tmp/trivy" "$LIB/trivy"
	if [ -z "$USER_MODE" ] && ! id "$SYSUSER" >/dev/null 2>&1; then
		if has useradd; then
			run useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /sbin/nologin "$SYSUSER"
		elif has adduser; then # busybox (Alpine)
			run addgroup -S "$SYSUSER"
			run adduser -S -D -H -h /nonexistent -s /sbin/nologin -G "$SYSUSER" "$SYSUSER"
		else
			say "useradd and adduser are missing; the image and report steps run as nobody"
		fi
	fi
fi

# the sign-in: you confirm the code in the browser, and the service sends a
# new collector key for this server
if [ -n "$SIGN_IN" ]; then
	bold "Sign in to connect this server to your account"
	if [ "$MODE" = docker ]; then
		say "+ docker run --rm --user 65534:65534 --read-only --cap-drop ALL $IMAGE login --url $URL --name \"$NAME\""
		KEY=$(docker run --rm --user 65534:65534 --read-only --cap-drop ALL --security-opt no-new-privileges \
			-e HTTPS_PROXY -e https_proxy -e NO_PROXY -e no_proxy "$IMAGE" login --url "$URL" --name "$NAME") || die "the sign-in failed; nothing was configured"
	else
		say "+ $LIB/vulnpocalypse-collector login --url $URL --name \"$NAME\""
		KEY=$("$LIB/vulnpocalypse-collector" login --url "$URL" --name "$NAME") || die "the sign-in failed; nothing was configured"
	fi
	KEY=$(printf %s "$KEY" | tr -d '\r\n ')
	case $KEY in "" | *[!A-Za-z0-9_-]*) die "the sign-in did not give a valid key" ;; esac
	ok "This server has its own collector key."
fi
# once a day at a random time between 01:00 and 05:59 (local time); --update
# keeps the time of the installed timer or cron line
r=$(($(random) % 300))
hour=$((1 + r / 60)) minute=$((r % 60))
if [ -n "$UPDATE" ]; then
	at=""
	for f in "$UNIT.timer" "$OLD_UNIT.timer"; do
		if [ -z "$at" ] && [ -f "$f" ]; then
			at=$(sed -n 's/^OnCalendar=\*-\*-\* \([0-9][0-9]*\):\([0-9][0-9]*\):00$/\1 \2/p' "$f")
		fi
	done
	for f in "$CRON_D" "$OLD_CRON_D"; do
		if [ -z "$at" ] && [ -f "$f" ]; then
			at=$(sed -n 's/^\([0-9][0-9]*\) \([0-9][0-9]*\) \* \* \* .*/\2 \1/p' "$f")
		fi
	done
	if [ -z "$at" ] && [ -n "$USER_MODE" ] && has crontab; then
		at=$(user_cron_line | sed -n 's/^\([0-9][0-9]*\) \([0-9][0-9]*\) \* \* \* .*/\2 \1/p')
	fi
	if [ -z "$at" ] && [ -f "$CRONTAB" ]; then
		at=$(sed -n 's/^\([0-9][0-9]*\) \([0-9][0-9]*\) \* \* \* .*# vulnpocalypse-[a-z]*$/\2 \1/p' "$CRONTAB" | head -n 1)
	fi
	set -- $at
	# without leading zeros (printf reads 08 as octal); 00 stays 0
	if [ $# -eq 2 ]; then
		hour=$(printf %s "$1" | sed 's/^0*\([0-9]\)/\1/') minute=$(printf %s "$2" | sed 's/^0*\([0-9]\)/\1/')
	fi
fi

# Pause any installed schedules before writing the new upload settings.
if [ -d /run/systemd/system ]; then
	for f in "$UNIT.timer" "$OLD_UNIT.timer"; do
		if [ -f "$f" ]; then run systemctl disable --now "${f##*/}"; fi
	done
	for f in "$UNIT.service" "$OLD_UNIT.service"; do
		if [ -f "$f" ]; then run systemctl stop "${f##*/}"; fi
	done
fi
if [ -f "$CRON_D" ]; then run rm -f "$CRON_D"; fi
if [ -f "$OLD_CRON_D" ]; then run rm -f "$OLD_CRON_D"; fi
if [ -f "$CRONTAB" ] && grep -q -e '# vulnpocalypse-collector$' -e '# vulnpocalypse-agent$' "$CRONTAB"; then
	say "+ remove the Vulnpocalypse entries from $CRONTAB"
	drop_cron_line
fi
[ -z "$USER_MODE" ] || drop_user_cron
run mkdir -p "$LIB" "$CONF_DIR"
run mkdir -p -m 700 "$STATE"

# the attestation policy of collectors before 0.6.0
if [ -f "$CONF_DIR/attestation-policy.json" ]; then run rm -f "$CONF_DIR/attestation-policy.json"; fi
write "$CONF_DIR/collector.conf" 600 <<EOF
# Vulnpocalypse collector settings. The collector reads KEY=value lines; a shell does not run this file.
# KEY: collector key (upload only). URL: the service. NAME: the server name in the dashboard.
# PATHS: app directories whose lockfiles are scanned. IMAGES: all, none or a list of images.
# EXCLUDE_IMAGES: images that are not scanned. MODE: docker or binary.
KEY=$KEY
URL=$URL
NAME=$NAME
MODE=$MODE
PATHS=$PATHS
IMAGES=$IMAGES
EXCLUDE_IMAGES=$EXCLUDE_IMAGES
EOF
if [ ! -s "$CONF_DIR/server-id" ]; then
	id=$(cat /proc/sys/kernel/random/uuid)
	say "$id" | write "$CONF_DIR/server-id" 644
fi

write "$LIB/run.sh" 755 <<'RUN_SH'
#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Vulnpocalypse collector wrapper, /usr/local/lib/vulnpocalypse/run.sh (written by install.sh).
# The daily timer runs "run.sh send". By hand:
#   run.sh scan --dry-run      collect and print the payload; nothing is sent
#   run.sh scan --output FILE  also write the payload to FILE
#   run.sh send --confirm      preview the scan and ask before sending it
#   run.sh checks              the local checks only
#   --explain                  print each step as it happens
# A run has four parts. This script, as root, runs a few read-only commands
# and docker save, and keeps their output in /var/lib/vulnpocalypse/work (mode
# 700, removed at the end). Then three steps, each its own process (its own
# container in Docker mode), so no step both reads the host and reads image
# content or talks to the network:
#   1. host step: reads the host files, read-only, without network
#   2. image step: reads only the saved images, as an unprivileged user,
#      without network, with memory and time limits
#   3. report step: reads only the results of steps 1 and 2, as an
#      unprivileged user; it prints the summary. For send, it downloads the
#      known vulnerabilities of the Linux releases and package types of the
#      scan, matches them with Trivy, and sends the findings sealed to the
#      report key of the account, with their counts by severity
set -u
umask 077
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
export PATH
# Without root (an install with install.sh --user, or a try-once run as an
# ordinary user) the files are below the home directory, and the commands that
# need root are left out: the checks that need them report unknown.
ROOT=""
[ "$(id -u)" = 0 ] && ROOT=1
if [ -n "$ROOT" ]; then
	LIB=/usr/local/lib/vulnpocalypse
	conf_default=/etc/vulnpocalypse/collector.conf state_default=/var/lib/vulnpocalypse
else
	# the collector next to this script (install.sh --user), else the one of a root install
	LIB=$(cd "$(dirname "$0")" 2>/dev/null && pwd)
	[ -x "$LIB/vulnpocalypse-collector" ] || LIB=/usr/local/lib/vulnpocalypse
	conf_default=${XDG_CONFIG_HOME:-$HOME/.config}/vulnpocalypse/collector.conf
	state_default=${XDG_STATE_HOME:-$HOME/.local/state}/vulnpocalypse
fi
# the VULNPOCALYPSE_* variables change paths and names for tests
CONF=${VULNPOCALYPSE_CONF:-$conf_default}
STATE=${VULNPOCALYPSE_STATE:-$state_default}
# Docker mode: the collector image by its digest, so the registry cannot hand out
# other content. collector/build.sh writes the digest at release; the registry
# name registry.invalid is a placeholder until the image is published.
IMAGE=${VULNPOCALYPSE_IMAGE:-ghcr.io/cdutsov/vulnpocalypse/collector:0.6.2@sha256:3636951d076a764c7821dcf97ec5a4aee1635acd5f5a385b0848e8957a661854}
CONTAINER=${VULNPOCALYPSE_CONTAINER:-vulnpocalypse-collector}
setting() { sed -n "s/^$1=//p" "$CONF" 2>/dev/null | tail -n 1 | tr -d "\"'"; }
has() { command -v "$1" >/dev/null 2>&1; }

# Colors and a spinner for a person at a terminal; plain text for the daily
# timer, pipes, NO_COLOR, TERM=dumb and VULNPOCALYPSE_COLOR=0. VULNPOCALYPSE_COLOR=1
# (or ascii) turns them on. The collector steps get VULNPOCALYPSE_COLOR, as they
# cannot see the terminal from their containers.
UI=""
case ${VULNPOCALYPSE_COLOR:-} in
0 | never) ;;
1 | always | ascii) UI=1 ;;
*) [ -t 1 ] && [ -t 2 ] && [ -z "${NO_COLOR:-}" ] && [ "${TERM:-dumb}" != dumb ] && UI=1 ;;
esac
DIM="" RED="" GREEN="" CYAN="" OFF="" OK="" NOK="" FRAMES="" E=""
if [ -n "$UI" ]; then
	E=$(printf '\033')
	DIM="${E}[2m" RED="${E}[1;31m" GREEN="${E}[32m" CYAN="${E}[36m" OFF="${E}[0m"
	# Unicode signs, or ASCII when the locale is not UTF-8 or on the Linux console
	case ${LC_ALL:-${LC_CTYPE:-${LANG:-}}} in *[Uu][Tt][Ff]-8* | *[Uu][Tt][Ff]8* | "") ascii="" ;; *) ascii=1 ;; esac
	[ "${TERM:-}" = linux ] || [ "${VULNPOCALYPSE_COLOR:-}" = ascii ] && ascii=1
	if [ -n "$ascii" ]; then
		OK=ok NOK=x FRAMES='- \ | /' VULNPOCALYPSE_COLOR=ascii
	else
		OK='✓' NOK='✗' FRAMES='⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏' VULNPOCALYPSE_COLOR=1
	fi
else
	VULNPOCALYPSE_COLOR=0
fi
export VULNPOCALYPSE_COLOR
die() { printf '%srun.sh: %s%s\n' "$RED" "$*" "$OFF" >&2; exit 1; }

# spin LABEL: a turning sign, LABEL and the seconds so far on stderr, until it
# is killed; it ends by itself when run.sh is gone
spin() {
	sp_t0=$(date +%s)
	printf '%s' "${E}[?25l" >&2
	while kill -0 $$ 2>/dev/null; do
		for f in $FRAMES; do
			printf '\r  %s%s%s %s %s%ss%s%s' "$CYAN" "$f" "$OFF" "$1" "$DIM" $(($(date +%s) - sp_t0)) "$OFF" "${E}[K" >&2
			sleep 0.1 2>/dev/null || sleep 1
		done
	done
	printf '\r%s%s' "${E}[K" "${E}[?25h" >&2
}
# step LABEL DONE CMD...: runs CMD. On a terminal the spinner shows LABEL
# meanwhile, and DONE stays as a line with the time it took (an empty DONE
# leaves no line); the stderr of CMD waits in a file until then.
spid=""
step() {
	st_label=$1 st_done=$2
	shift 2
	if [ -z "$UI" ] || [ -n "$explain" ]; then
		"$@"
		return
	fi
	st_t0=$(date +%s)
	spin "$st_label" &
	spid=$!
	"$@" 2>"$W/step.err" && st_rc=0 || st_rc=$?
	kill "$spid" 2>/dev/null
	wait "$spid" 2>/dev/null
	spid=""
	printf '\r%s%s' "${E}[K" "${E}[?25h" >&2
	if [ "$st_rc" != 0 ]; then
		printf '  %s%s %s%s\n' "$RED" "$NOK" "$st_label" "$OFF" >&2
	elif [ -n "$st_done" ]; then
		done_line "$st_done" $(($(date +%s) - st_t0))
	fi
	cat "$W/step.err" >&2
	return "$st_rc"
}
# done_line TEXT SECONDS
done_line() {
	if [ -n "$UI" ]; then printf '  %s%s%s %s %s%ss%s\n' "$GREEN" "$OK" "$OFF" "$1" "$DIM" "$2" "$OFF" >&2; fi
}

cmd=${1:-}
[ $# -gt 0 ] && shift
case $cmd in scan | send | checks) ;; *) die "usage: run.sh scan|send|checks [--dry-run] [--confirm] [--explain] [--output FILE]" ;; esac
dry="" explain="" output="" confirm=""
while [ $# -gt 0 ]; do
	case $1 in
	--dry-run) dry=--dry-run ;;
	--confirm) confirm=1 ;;
	--explain) explain=--explain ;;
	--output) [ $# -gt 1 ] || die "--output needs a file name"; output=$2; shift ;;
	*) die "unknown option $1" ;;
	esac
	shift
done
[ -z "$confirm" ] || { [ "$cmd" = send ] && [ -z "$dry" ]; } ||
	die "--confirm is for send without --dry-run"

# collector.conf holds the key and the URL: only its owner may change it (root,
# or the user of an install with install.sh --user)
conf=""
if [ -f "$CONF" ]; then
	# shellcheck disable=SC2046 # owner and mode as $1 and $2
	set -- $(stat -L -c '%u %a' "$CONF")
	if [ -n "$ROOT" ]; then
		[ "${1:-}" = 0 ] || die "$CONF is not owned by root: chown root:root $CONF and check its content"
	else
		[ "${1:-}" = "$(id -u)" ] || die "$CONF is not owned by you ($(id -un)): check its owner and content"
	fi
	case ${2:-} in *[2367]? | *[2367]) die "group or others may write $CONF: chmod 600 $CONF and check its content" ;; esac
	case ${2:-} in *[1-7]? | *[1-7]) chmod 600 "$CONF" && echo "run.sh: $CONF was readable by group or others, set to mode 600" >&2 ;; esac
	conf=--config
fi
MODE=$(setting MODE) IMAGES=$(setting IMAGES) PATHS=$(setting PATHS | tr ',' ' ')
# without collector.conf (a try-once run): Docker when it runs, else the binary
if [ -z "$MODE" ]; then
	if has docker && docker info >/dev/null 2>&1; then MODE=docker; else MODE=binary; fi
fi
EXCLUDE=" $(setting EXCLUDE_IMAGES | tr ',' ' ') "
if [ "$MODE" = docker ]; then
	printf %s "$IMAGE" | grep -Eq '@sha256:[0-9a-f]{64}$' ||
		die "the collector image $IMAGE is not pinned by its digest (@sha256:...); it is not started"
fi

# one run at a time; the work directory of a run that was killed is removed
made_state=""
[ -d "$STATE" ] || { mkdir -p "$STATE" && made_state=1; }
if has flock; then
	exec 9>"$STATE/run.lock"
	flock -n 9 || die "another run is in progress ($STATE/run.lock)"
fi
W=$STATE/work H=$STATE/work/host
# shellcheck disable=SC2317 # called by the trap
cleanup() {
	if [ -n "$spid" ]; then
		kill "$spid" 2>/dev/null
		printf '\r%s%s' "${E}[K" "${E}[?25h" >&2
	fi
	rm -rf "$W"
	if [ -n "$made_state" ]; then rm -f "$STATE/run.lock" && rmdir "$STATE" 2>/dev/null; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
rm -rf "$W"
mkdir -p "$H/images" "$W/host-tmp" "$W/images" "$W/keep" "$W/tmp" || exit 1
: >"$W/images.json"
# the unprivileged user of steps 2 and 3: in the containers 65534 (nobody);
# in binary mode the user vulnpocalypse that install.sh makes (else nobody),
# which may pass through /var/lib/vulnpocalypse and the work directory (mode 710)
if [ "$MODE" = docker ]; then
	SUSER=65534 SUID=65534 SGID=65534
	docker rm -f "$CONTAINER-host" "$CONTAINER-images" "$CONTAINER-report" >/dev/null 2>&1
elif [ -z "$ROOT" ]; then
	# without root every step runs as the user who started run.sh
	SUSER=$(id -un) SUID=$(id -u) SGID=$(id -g)
else
	SUSER=vulnpocalypse
	id "$SUSER" >/dev/null 2>&1 || SUSER=nobody
	SUID=$(id -u "$SUSER") SGID=$(id -g "$SUSER")
	chgrp "$SGID" "$STATE" "$W" && chmod 710 "$STATE" "$W"
fi
chgrp "$SGID" "$W/images" "$W/keep" "$W/tmp" && chmod 750 "$W/images" && chmod 770 "$W/keep" "$W/tmp"
[ -n "$ROOT" ] || [ "$MODE" = docker ] || [ -x "$LIB/vulnpocalypse-collector" ] ||
	die "the collector is not installed for this user: sh install.sh --user, or run it with sudo"

# --- what the collector cannot read from files, into $H (root only)
# shellcheck disable=SC2317 # called by step
read_host() {
	# without root: only the commands that an ordinary user may run. sshd -T
	# reads the host keys, nft and iptables-save need CAP_NET_ADMIN, and the
	# maps of the processes of other users are closed; the checks that use
	# them report unknown. Partial maps would rank packages as not running.
	if [ -z "$ROOT" ]; then
		has ss && ss -Hltunpe >"$H/ss.txt" 2>/dev/null # names of own processes only
		read_updates
		return 0
	fi
	# effective sshd settings, after Include files and defaults; RHEL 8 starts
	# sshd with its crypto policy as options (CRYPTO_POLICY), so they are added
	# here as the service adds them (read with sed, not run as shell code)
	policy=$(sed -n "s/^CRYPTO_POLICY=['\"]\{0,1\}\([^'\"]*\)['\"]\{0,1\}\$/\1/p" \
		/etc/crypto-policies/back-ends/opensshserver.config /etc/sysconfig/sshd 2>/dev/null | tail -n 1)
	# shellcheck disable=SC2086 # the policy is a list of -o options
	has sshd && sshd -T $policy >"$H/sshd-t.txt" 2>/dev/null
	# firewall rules: the collector sends only whether incoming traffic is filtered
	has nft && nft list ruleset >"$H/nft.txt" 2>/dev/null
	has iptables-save && iptables-save >"$H/iptables.txt" 2>/dev/null
	# listening sockets with process names (a container cannot see the names)
	has ss && ss -Hltunpe >"$H/ss.txt" 2>/dev/null
	# the files each program of the host has loaded, paths only ("PID<TAB>path",
	# " (deleted)" when an update replaced the file): which packages run, and
	# which programs need a restart. Processes with another root directory
	# (containers, chroots) are left out.
	for p in /proc/[0-9]*; do
		[ "${p#/proc/}" = "$$" ] && continue
		# shellcheck disable=SC3013 # -ef: dash, bash and busybox sh have it
		[ "$p/root" -ef /proc/1/root ] || continue
		awk -v p="${p#/proc/}" '$6 ~ /^\// { f = $6; for (i = 7; i <= NF; i++) f = f " " $i; if (!(f in s)) { s[f]; print p "\t" f } }' "$p/maps" 2>/dev/null
	done >"$H/maps.txt"
	# RPM: the packages of those files and of the setuid-root files (the
	# collector reads dpkg and apk databases itself), each path also in its
	# other form (/usr/lib64/libc.so.6 and /lib64/libc.so.6: RPM lists either)
	if has rpm && [ -s "$H/maps.txt" ]; then
		cut -f2 "$H/maps.txt" | sed 's/ (deleted)$//' |
			sed -n -e p -e 's#^/usr/#/#p' -e t -e 's#^/#/usr/#p' | sort -u >"$H/rpm-paths.txt"
		# FILEMODES is decimal: 2048 is the setuid bit
		rpm -qa --qf '[%{FILEMODES}\t%{FILEUSERNAME}\t%{FILENAMES}\t%{=NAME}\n]' 2>/dev/null |
			awk -F '\t' 'NR == FNR { want[$0]; next } $3 in want || (int($1 / 2048) % 2 && $2 == "root") { print $3 "\t" $4 }' "$H/rpm-paths.txt" - >"$H/rpm-owners.txt"
		rm -f "$H/rpm-paths.txt"
	fi
	read_updates
	return 0
}
# upgradable packages from the local package lists: no download, no lock
read_updates() {
	if has apt-get; then
		apt-get -s -o Debug::NoLocking=1 dist-upgrade >"$H/apt-upgrade.txt" 2>/dev/null
	elif has dnf; then
		dnf -C -q check-update >"$H/dnf-check-update.txt" 2>/dev/null
		dnf -C -q updateinfo list --security >"$H/dnf-security.txt" 2>/dev/null
	elif has apk; then
		apk version -l '<' >"$H/apk-version.txt" 2>/dev/null
	fi
	# the reboot flag of Debian and Ubuntu (the container does not mount /run)
	cp /run/reboot-required /run/reboot-required.pkgs "$H/" 2>/dev/null
}
step "Reading the settings of the host" "Settings of the host" read_host

# Docker: settings of the running containers (only the fields the checks
# read, no environment variables), and their images as tar files in $W/images
docker_ok=""
if has docker && docker info >/dev/null 2>"$H/docker-error.txt"; then
	docker_ok=1
	rm -f "$H/docker-error.txt"
	ids=$(docker ps -q)
	f='{"Name":{{json .Name}},"Image":{{json .Image}},"Config":{"Image":{{json .Config.Image}},"User":{{json .Config.User}}},'
	f=$f'"HostConfig":{"Privileged":{{json .HostConfig.Privileged}},"NetworkMode":{{json .HostConfig.NetworkMode}},"PidMode":{{json .HostConfig.PidMode}},'
	f=$f'"CapAdd":{{json .HostConfig.CapAdd}},"UsernsMode":{{json .HostConfig.UsernsMode}}},"State":{"Pid":{{json .State.Pid}}},'
	f=$f'"Mounts":{{json .Mounts}},"NetworkSettings":{"Ports":{{json .NetworkSettings.Ports}}}}'
	# shellcheck disable=SC2086 # one argument per container id
	if [ -n "$ids" ]; then docker inspect --format "$f" $ids | sed '1s/^/[/; $!s/$/,/; $s/$/]/' >"$H/containers.json"; else echo '[]' >"$H/containers.json"; fi
	docker info --format '{{json .SecurityOptions}}' >"$H/docker-security.json" 2>/dev/null
elif has dockerd || [ -S /var/run/docker.sock ]; then
	# Docker is installed but does not answer: the report says so, and the
	# images of the last run are sent with this error (their findings stay)
	[ -s "$H/docker-error.txt" ] || echo "docker info failed" >"$H/docker-error.txt"
else
	rm -f "$H/docker-error.txt"
fi
if [ -n "$docker_ok" ] || [ -f "$H/docker-error.txt" ]; then
	case ${IMAGES:-all} in
	all) if [ -n "$docker_ok" ]; then list=$(docker ps --format '{{.Image}}' | sort -u); else list=$(cat "$STATE/images.txt" 2>/dev/null); fi ;;
	none) list= ;;
	*) list=$(echo "$IMAGES" | tr ',' ' ') ;;
	esac
	[ "$cmd" = checks ] && list= # the checks do not need the images
	[ -n "$docker_ok" ] && [ "${IMAGES:-all}" = all ] && [ "$cmd" != checks ] && printf '%s\n' "$list" >"$STATE/images.txt"
	# Save one platform per tar for Trivy. Docker before API 1.48 uses
	# the original export command.
	# shellcheck disable=SC2317 # called by step
	save_image() {
		if [ -n "$3" ]; then
			docker save -o "$W/images/$1.tar" --platform "$3" "$2" 2>"$H/images/$1.err" && return 0
			grep -Eq 'unknown flag: --platform|"(--)?platform" requires API version' "$H/images/$1.err" || return 1
		fi
		docker save -o "$W/images/$1.tar" "$2" 2>"$H/images/$1.err"
	}
	total=0
	for img in $list; do
		case $EXCLUDE in *" $img "*) ;; *) total=$((total + 1)) ;; esac
	done
	n=0 t0=$(date +%s)
	for img in $list; do
		case $EXCLUDE in *" $img "*) continue ;; esac
		n=$((n + 1))
		printf '%s\t%s\n' "$n" "$img" >>"$H/images/list.txt"
		if [ -z "$docker_ok" ]; then
			cp "$H/docker-error.txt" "$H/images/$n.err"
			continue
		fi
		docker image inspect --format '[{"Id":{{json .Id}},"Created":{{json .Created}},"RepoDigests":{{json .RepoDigests}}}]' "$img" >"$H/images/$n.json" 2>/dev/null
		# keep 2 GB free on the disk of the work directory
		details=$(docker image inspect -f '{{.Size}}{{if and .Os .Architecture}} {{.Os}}/{{.Architecture}}{{if .Variant}}/{{.Variant}}{{end}}{{end}}' "$img" 2>/dev/null ||
			docker image inspect -f '{{.Size}}' "$img" 2>/dev/null || echo 0)
		size=${details%% *}
		platform=${details#"$size"}
		platform=${platform# }
		free=$(df -Pk "$W" | awk 'NR == 2 { print $4 }')
		if [ $((size / 1024 + 2097152)) -gt "$free" ]; then
			echo "not enough disk space for docker save in $W" >"$H/images/$n.err"
		elif step "Saving image $n of $total: $img" "" save_image "$n" "$img" "$platform"; then
			rm -f "$H/images/$n.err"
		else
			rm -f "$W/images/$n.tar"
			[ -s "$H/images/$n.err" ] || echo "docker save failed" >"$H/images/$n.err"
		fi
	done
	if [ -n "$docker_ok" ] && [ "$n" -gt 0 ]; then
		saved=$(find "$W/images" -name '*.tar' | wc -l | tr -d ' ')
		done_line "Images saved for the scan: $saved of $n" $(($(date +%s) - t0))
	fi
	cp "$H/images/list.txt" "$W/images/" 2>/dev/null
	chgrp -R "$SGID" "$W/images" && chmod -R g+rX "$W/images"
fi

# as_user CMD...: steps 2 and 3 of binary mode, as $SUSER, with at most 4 GB
# of address space and 1 hour of CPU time (the collector stops itself at --time-limit)
as_user() {
	if [ -z "$ROOT" ]; then
		(
			TMPDIR=$W/tmp HOME=$W/tmp
			export TMPDIR HOME
			exec nice -n 10 "$@"
		)
		return
	fi
	(
		# shellcheck disable=SC3045 # dash, bash and busybox sh have -v and -t
		ulimit -v 4194304
		# shellcheck disable=SC3045
		ulimit -t 3600
		TMPDIR=$W/tmp HOME=$W/tmp
		export TMPDIR HOME
		if setpriv --help 2>&1 | grep -q -- --reuid; then
			exec nice -n 10 setpriv --reuid="$SUID" --regid="$SGID" --clear-groups --no-new-privs -- "$@"
		elif has su; then # busybox (Alpine)
			# shellcheck disable=SC2016 # expanded by the shell of su
			exec nice -n 10 su -s /bin/sh -c 'exec "$0" "$@"' -- "$SUSER" "$@"
		fi
		echo "run.sh: setpriv and su are missing; this step runs as root" >&2
		exec nice -n 10 "$@"
	)
}

noroot=""
[ -n "$ROOT" ] || noroot=--without-root
# what the spinner says while the collector steps run
if [ "$cmd" = checks ]; then
	label1="Running the checks" done1="Checks"
else
	label1="Listing the packages of the host and running the checks" done1="Packages of the host and checks"
fi
nimg=0
[ -s "$W/images/list.txt" ] && nimg=$(wc -l <"$W/images/list.txt" | tr -d ' ')
label2="Listing the packages of $nimg images" done2="Packages of $nimg images"
[ "$nimg" = 1 ] && label2="Listing the packages of 1 image" done2="Packages of 1 image"

if [ "$MODE" = docker ]; then
	docker image inspect "$IMAGE" >/dev/null 2>&1 ||
		step "Pulling the collector image" "Collector image pulled by its digest" docker pull -q "$IMAGE" >/dev/null ||
		die "could not pull the collector image $IMAGE"

	# --- 1. host step: the host read-only, no network, root with only the
	# right to read any file (DAC_READ_SEARCH: /etc/shadow, package files)
	m=""
	# collector.conf: key, URL, server name, app paths
	[ -n "$conf" ] && m="$m -v $CONF:/config/collector.conf:ro" && conf="--config /config/collector.conf"
	# release files, server-id, sshd, accounts, sudo, updates and firewall settings
	m="$m -v /etc:/host/etc:ro"
	# installed programs and libraries (host package list) and kernels
	m="$m -v /usr:/host/usr:ro"
	# listening sockets, process names, kernel settings, uptime
	m="$m -v /proc:/host/proc:ro"
	# AppArmor or SELinux state, virtualization (DMI vendor and product)
	m="$m -v /sys:/host/sys:ro"
	# package databases and kernels outside /usr
	for d in /var/lib/dpkg /var/lib/rpm /lib/apk/db /lib/modules; do
		[ -d "$d" ] && [ "$(readlink -f "$d")" = "$d" ] && m="$m -v $d:/host$d:ro"
	done
	# app directories of PATHS (the collector reads their lockfiles)
	for d in $PATHS; do [ -d "$d" ] && m="$m -v $d:/host$d:ro"; done
	# the output of the commands above (not the images)
	m="$m -v $H:/input:ro"
	step1=host
	[ "$cmd" = checks ] && step1=checks
	# shellcheck disable=SC2317 # called by step
	host_step() {
		# shellcheck disable=SC2086 # $m holds the mounts, paths without spaces
		docker run --rm --name "$CONTAINER-host" --network none \
			--cpus 1 --memory 1g --cpu-shares 256 --pids-limit 200 \
			--read-only --tmpfs /tmp:size=1g --cap-drop ALL --cap-add DAC_READ_SEARCH \
			--security-opt no-new-privileges -e VULNPOCALYPSE_COLOR \
			$m "$IMAGE" $step1 $explain $noroot $conf --mode docker --root /host --input /input --time-limit 30m >"$W/host.json"
	}
	step "$label1" "$done1" host_step || die "the host step failed"
	[ "$cmd" = checks ] && { cat "$W/host.json"; exit 0; }

	# --- 2. image step: only the saved images, read-only; user nobody, no
	# capabilities, no network
	# shellcheck disable=SC2317 # called by step
	images_step() {
		# shellcheck disable=SC2086
		docker run --rm --name "$CONTAINER-images" --network none --user 65534:65534 \
			--cpus 1 --memory 1g --cpu-shares 256 --pids-limit 200 \
			--read-only --tmpfs /tmp:size=1g --cap-drop ALL --security-opt no-new-privileges \
			-v "$W/images:/images:ro" "$IMAGE" images $explain --input /images --time-limit 1h >"$W/images.json"
	}
	if [ -s "$W/images/list.txt" ]; then
		step "$label2" "$done2" images_step ||
			echo "run.sh: the image step failed; the report lists the images without packages" >&2
	fi
	if [ -n "$UI" ] && [ -z "$explain" ]; then echo >&2; fi

	# --- 3. report step: user nobody, no capabilities, only the saved scan.
	report_step() {
		net=none
		# send: the network, and room in /tmp for the advisories and Trivy
		[ "$1" = send ] && [ -z "$dry" ] && net=bridge
		cat "$W/host.json" "$W/images.json" | docker run --rm -i --name "$CONTAINER-report" --network "$net" --user 65534:65534 \
			--cpus 1 --memory 1g --cpu-shares 256 --pids-limit 100 \
			--read-only --tmpfs /tmp:size=512m --cap-drop ALL --security-opt no-new-privileges \
			-e HTTPS_PROXY -e https_proxy -e NO_PROXY -e no_proxy -e VULNPOCALYPSE_COLOR \
			-v "$W/keep:/keep" "$IMAGE" report "$@" --state /keep --time-limit 30m
	}
	report_output=/keep/payload.json
else
	# --- 1. host step: root, reads the host files (no network use)
	[ -n "$conf" ] && conf="--config $CONF"
	step1=host
	[ "$cmd" = checks ] && step1=checks
	# shellcheck disable=SC2317 # called by step
	host_step() {
		# shellcheck disable=SC2086
		TMPDIR=$W/host-tmp nice -n 10 "$LIB/vulnpocalypse-collector" $step1 $explain $noroot $conf --mode binary --root / --input "$H" \
			--trivy "$LIB/trivy" --time-limit 30m >"$W/host.json"
	}
	step "$label1" "$done1" host_step || die "the host step failed"
	[ "$cmd" = checks ] && { cat "$W/host.json"; exit 0; }

	# --- 2. image step: only the saved images, as $SUSER
	# shellcheck disable=SC2317 # called by step
	images_step() {
		# shellcheck disable=SC2086
		as_user "$LIB/vulnpocalypse-collector" images $explain --input "$W/images" --trivy "$LIB/trivy" --time-limit 1h >"$W/images.json"
	}
	if [ -s "$W/images/list.txt" ]; then
		step "$label2" "$done2" images_step ||
			echo "run.sh: the image step failed; the report lists the images without packages" >&2
	fi
	if [ -n "$UI" ] && [ -z "$explain" ]; then echo >&2; fi

	# --- 3. report step: only the saved scan, as $SUSER
	report_step() {
		cat "$W/host.json" "$W/images.json" | as_user "$LIB/vulnpocalypse-collector" report "$@" --state "$W/keep" --time-limit 30m
	}
	report_output=$W/keep/payload.json
fi

if [ "$cmd" = send ] && [ -z "$dry" ]; then
	case $(setting URL) in
	https://*) transport="The collector matches the packages here and seals the findings to the report key of your account; the service reads only their counts. HTTPS (TLS) protects the transfer." ;;
	*) transport="" ;;
	esac
fi

# Preview and upload read the same saved host and image results. Only the
# upload process can use the network in Docker mode.
set --
[ -n "$explain" ] && set -- "$@" "$explain"
[ -n "$dry" ] && set -- "$@" "$dry"
[ -n "$output" ] && set -- "$@" --output "$report_output"
rc=0
if [ -n "$confirm" ]; then
	report_step scan "$@" || die "could not prepare the report"
	[ -z "$transport" ] || printf '%s\n' "$transport"
	printf 'Send this report now? [Y/n] '
	if IFS= read -r answer; then
		case $answer in [Nn]*) answer=no ;; *) answer=yes ;; esac
	else
		answer=no
	fi
	if [ "$answer" = yes ]; then
		# The released collector prints its summary again when it uploads.
		# Show the receipt after its final summary line. Keep any unexpected
		# output and leave error diagnostics on stderr.
		VULNPOCALYPSE_COLOR=0 report_step send "$@" >"$W/send.out" || rc=$?
		if grep -q '^Payload[[:space:]]' "$W/send.out"; then
			sed '1,/^Payload[[:space:]]/d' "$W/send.out"
		else
			cat "$W/send.out"
		fi
	else
		printf '%s\n' "Report skipped."
	fi
else
	[ -z "${transport:-}" ] || printf '%s\n' "$transport"
	report_step "$cmd" "$@" || rc=$?
fi

if [ -n "$output" ]; then
	if [ -f "$W/keep/payload.json" ] && [ ! -h "$W/keep/payload.json" ]; then cat "$W/keep/payload.json" >"$output"; fi
fi
exit $rc
RUN_SH

drop_old_names
if [ -n "$UPDATE" ]; then
	if [ "$MODE" = docker ] && [ -n "$OLD_IMAGE" ] && [ "$OLD_IMAGE" != "$IMAGE" ] && docker image inspect "$OLD_IMAGE" >/dev/null 2>&1; then
		run_step "Removing the image of the old collector" docker rmi "$OLD_IMAGE" || say "The old image $OLD_IMAGE stays (docker rmi failed)."
	fi
else
	say ""
	say "Files: $CONF_DIR/collector.conf, $CONF_DIR/server-id, $LIB/, $STATE/"
	hint "To inspect the report locally: " "$SUDO$LIB/run.sh scan --dry-run"
fi

send=1 failed="" confirm=""
if [ -n "$NOSEND" ]; then
	send=""
	if [ -z "$UPDATE" ]; then
		bold "First scan preview"
		run "$LIB/run.sh" scan || say "The scan failed; the output above says why."
	fi
elif [ -z "$UPDATE" ] && [ -z "$YES" ] && [ -t 0 ]; then
	confirm=--confirm
fi
if [ -n "$send" ]; then
	if [ -n "$UPDATE" ]; then
		say ""
		bold "A report with the new collector:"
	fi
	# shellcheck disable=SC2086 # confirm is empty or a single flag
	run "$LIB/run.sh" send $confirm || failed=1
fi

if [ -n "$USER_MODE" ]; then
	if has crontab; then
		say "+ add a line to your crontab"
		{
			crontab -l 2>/dev/null || true
			# cron does not set XDG_CONFIG_HOME and XDG_STATE_HOME: the paths go with the line
			say "$minute $hour * * * VULNPOCALYPSE_CONF=$CONF_DIR/collector.conf VULNPOCALYPSE_STATE=$STATE $LIB/run.sh send >/dev/null 2>&1 # vulnpocalypse-collector"
		} | crontab -
		when="cron (crontab -l)"
	else
		when=""
		say "crontab is missing: run $LIB/run.sh send once a day yourself."
	fi
elif [ -d /run/systemd/system ]; then
	# the limits apply to run.sh and, in binary mode, to the collector steps
	write "$UNIT.service" 644 <<EOF
[Unit]
Description=Vulnpocalypse collector: send the daily security report
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=$LIB/run.sh send
Nice=10
IOSchedulingClass=idle
TimeoutStartSec=3h
MemoryMax=2G
CPUQuota=100%
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=read-only
PrivateTmp=yes
ProtectKernelTunables=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
EOF
	write "$UNIT.timer" 644 <<EOF
[Unit]
Description=Vulnpocalypse collector, once a day

[Timer]
OnCalendar=*-*-* $hour:$minute:00
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
EOF
	run systemctl daemon-reload
	# Start from the next scheduled run. An old stamp can trigger an upload
	# as soon as the timer starts. Remove it here for systemd versions without
	# systemctl clean --what=state.
	run rm -f /var/lib/systemd/timers/stamp-vulnpocalypse-collector.timer
	run systemctl enable --now vulnpocalypse-collector.timer
	when="the timer vulnpocalypse-collector.timer (systemctl list-timers vulnpocalypse-collector.timer)"
elif { has cron || has crond; } && [ -d /etc/cron.d ]; then
	say "$minute $hour * * * root $LIB/run.sh send >/dev/null 2>&1" | write "$CRON_D" 644
	when="cron ($CRON_D)"
elif has crond && [ -f "$CRONTAB" ]; then # busybox crond (Alpine)
	say "+ add a line to $CRONTAB"
	say "$minute $hour * * * $LIB/run.sh send >/dev/null 2>&1 # vulnpocalypse-collector" >>"$CRONTAB"
	when="cron ($CRONTAB)"
else
	when=""
	say "There is no systemd and no cron here: run $LIB/run.sh send once a day yourself."
fi
at="$hour:$(printf %02d "$minute")"
if [ -n "$UPDATE" ]; then
	if [ -z "$send" ]; then
		ok "Updated to $VERSION. The next report goes out with ${when:-your daily run} at $at."
	elif [ -n "$failed" ]; then
		say ""
		bold "The collector is updated to $VERSION, but the report was not sent; the lines above say why."
		hint "To try again: " "$SUDO$LIB/run.sh send"
		exit 1
	else
		ok "Updated to $VERSION; the dashboard shows the new version."
	fi
	exit 0
fi

if [ -z "$send" ]; then
	hint "Not sent now. The first report goes out with ${when:-your daily run} at $at. To send it now: " "$SUDO$LIB/run.sh send"
elif [ -n "$failed" ]; then
	say ""
	bold "The first report was not sent; the lines above say why."
	say "The collector is installed${when:+, and $when sends the next report at $at}."
	hint "To try again: " "$SUDO$LIB/run.sh send"
	hint "To remove the collector: " "${SUDO}sh install.sh --uninstall${USER_MODE:+ --user}"
	exit 1
fi
hint "To remove the collector: " "${SUDO}sh install.sh --uninstall${USER_MODE:+ --user}"
