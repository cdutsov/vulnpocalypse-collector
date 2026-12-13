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
