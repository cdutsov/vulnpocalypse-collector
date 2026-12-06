#!/bin/sh
# Runs inside a throwaway test container (install-matrix.sh): install.sh in
# binary mode, the files it wrote, a dry run (with an image saved by a
# stand-in docker command, so the image step runs as the user vulnpocalypse),
# Docker down, collector.conf modes, a wrong checksum, --uninstall; on Rocky 8
# the sshd drop-in and crypto policy test; in Debian also Docker mode with a
# stand-in docker command.
set -u
img=$1
A=/repo/collector
rc=0
ok() { echo "ok   $img: $*"; }
bad() { echo "FAIL $img: $*"; rc=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
mode() { stat -c %a "$1" 2>/dev/null; }
KEY=vp_test_0123456789
# the release that install.sh names (collector/build.sh writes both lines)
# shellcheck disable=SC2034 # used in the check strings (eval)
IMG=$(sed -n 's/^IMAGE=\([^ ]*@sha256:[0-9a-f]*\)$/\1/p' $A/install.sh)
VER=$(sed -n 's/^VERSION=//p' $A/install.sh)

mkdir -p /tmp/from
cp "$A/dist/vulnpocalypse-collector-$VER-linux-amd64" /dl/trivy_0.76.2_Linux-64bit.tar.gz /tmp/from/
# a scheduler: Debian and Rocky get a stand-in cron daemon and /etc/cron.d;
# Ubuntu stays without one (its image has /etc/cron.d, but not cron);
# Alpine has busybox crond and its crontab
case $img in
debian*) mkdir -p /etc/cron.d && printf '#!/bin/sh\n' >/usr/sbin/cron && chmod 755 /usr/sbin/cron ;;
rocky*) mkdir -p /etc/cron.d && printf '#!/bin/sh\n' >/usr/sbin/crond && chmod 755 /usr/sbin/crond ;;
esac
[ -f /etc/crontabs/root ] && cp /etc/crontabs/root /tmp/crontab.before

# the key on the command line is refused; from a file it is read
sh $A/install.sh --key $KEY --from /tmp/from </dev/null >/tmp/key-arg.log 2>&1
check "--key KEY is refused" '[ $? != 0 ] && grep -q "does not go on the command line" /tmp/key-arg.log && [ ! -e /etc/vulnpocalypse ]'
printf '%s\n' "$KEY" >/tmp/key && chmod 600 /tmp/key
# without a key and without a terminal (no sign-in) the install stops
sh $A/install.sh --from /tmp/from </dev/null >/tmp/no-key.log 2>&1
check "a missing key without a terminal is refused" '[ $? != 0 ] && grep -q "run this again on a terminal to sign in" /tmp/no-key.log && [ ! -e /etc/vulnpocalypse/collector.conf ]'
sh $A/install.sh --key-file /tmp/key --url https://vulnpocalypse.invalid --from /tmp/from \
	--name "test $img" --paths /repo/collector/testdata/lockfiles --no-send </dev/null >/tmp/install.log 2>&1
code=$?
check "install.sh exits 0" '[ $code = 0 ]'
[ $code = 0 ] || cat /tmp/install.log
check "collector.conf has mode 600" '[ "$(mode /etc/vulnpocalypse/collector.conf)" = 600 ]'
check "collector.conf has the settings" 'grep -qx "MODE=binary" /etc/vulnpocalypse/collector.conf && grep -qx "KEY=$KEY" /etc/vulnpocalypse/collector.conf && grep -qx "NAME=test $img" /etc/vulnpocalypse/collector.conf && ! grep -q "^RECIPIENT=" /etc/vulnpocalypse/collector.conf'
check "the key is not printed" '! grep -q "$KEY" /tmp/install.log'
check "server-id is a UUID" 'grep -Eqx "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" /etc/vulnpocalypse/server-id'
check "run.sh is the wrapper of the repository" '[ "$(cksum <$A/run.sh)" = "$(cksum </usr/local/lib/vulnpocalypse/run.sh)" ] && [ "$(mode /usr/local/lib/vulnpocalypse/run.sh)" = 755 ]'
check "collector and trivy are installed" '[ -x /usr/local/lib/vulnpocalypse/vulnpocalypse-collector ] && [ -x /usr/local/lib/vulnpocalypse/trivy ]'
check "the user vulnpocalypse exists" 'id vulnpocalypse >/dev/null 2>&1 && [ "$(id -u vulnpocalypse)" != 0 ]'
check "state directory has mode 700 or 710" '[ "$(mode /var/lib/vulnpocalypse)" = 700 ] || [ "$(mode /var/lib/vulnpocalypse)" = 710 ]'
check "every write is printed" '[ "$(grep -c "^+ write" /tmp/install.log)" -ge 3 ]'
check "both sums are checked" '[ "$(grep -c "SHA-256 of .* is correct" /tmp/install.log)" = 2 ]'
check "the first run shows a summary" 'grep -q "^Checks  " /tmp/install.log && grep -q "Nothing was sent" /tmp/install.log'
check "--no-send leaves the first report to the daily run" 'grep -q "Not sent now. The first report goes out with" /tmp/install.log && ! grep -q "^+ .*run.sh send$" /tmp/install.log'
check "the work directory is removed" '[ ! -e /var/lib/vulnpocalypse/work ]'
case $img in
debian* | rocky*) check "cron.d line" 'grep -q "^[0-9]* [1-5] \* \* \* root /usr/local/lib/vulnpocalypse/run.sh send" /etc/cron.d/vulnpocalypse-collector' ;;
alpine*) check "crontab line" 'grep -q "/usr/local/lib/vulnpocalypse/run.sh send >/dev/null 2>&1 # vulnpocalypse-collector$" /etc/crontabs/root' ;;
*) check "no scheduler message" 'grep -q "There is no systemd and no cron here" /tmp/install.log' ;;
esac

# --update: the key and settings stay (EXCLUDE_IMAGES too), the time of the
# daily run stays, the crontab of Alpine keeps one line, the key is not printed
sed -i 's/^EXCLUDE_IMAGES=.*/EXCLUDE_IMAGES=foo:1/' /etc/vulnpocalypse/collector.conf
# minute 00 and hour 03 (expr and printf trip over 0 and 08)
[ -f /etc/cron.d/vulnpocalypse-collector ] && sed -i 's/^[0-9]* [0-9]* /00 03 /' /etc/cron.d/vulnpocalypse-collector
[ -f /etc/crontabs/root ] && sed -i 's/^[0-9]* [0-9]* \(.*# vulnpocalypse-collector\)$/00 03 \1/' /etc/crontabs/root
cp /etc/vulnpocalypse/collector.conf /tmp/conf.before
cron_line() { cat /etc/cron.d/vulnpocalypse-collector /etc/crontabs/root 2>/dev/null | grep vulnpocalypse; }
cron_line >/tmp/cron.before
sh $A/install.sh --update --from /tmp/from --no-send </dev/null >/tmp/update.log 2>&1
code=$?
check "--update exits 0" '[ $code = 0 ]'
[ $code = 0 ] || cat /tmp/update.log
check "--update says the versions" 'grep -q "^Updating the Vulnpocalypse collector from $VER to $VER in binary mode (\"test $img\")" /tmp/update.log && grep -q "Updated to $VER. The next report goes out with" /tmp/update.log'
check "--update keeps collector.conf" '[ "$(cksum </tmp/conf.before)" = "$(cksum </etc/vulnpocalypse/collector.conf)" ] && [ "$(mode /etc/vulnpocalypse/collector.conf)" = 600 ]'
check "--update keeps the time of the daily run" '[ "$(sed "s/^00 03 /0 3 /" /tmp/cron.before | cksum)" = "$(cron_line | cksum)" ] && [ "$(cron_line | wc -l)" -le 1 ]'
check "--update does not print the key and does not ask" '! grep -q "$KEY" /tmp/update.log && ! grep -q "Collector key" /tmp/update.log'
check "--update --no-send does not send" '! grep -q "^+ .*run.sh send$" /tmp/update.log'

# --update over a collector before 0.3.0 (vulnpocalypse-agent): the settings
# come from agent.conf, the time from its cron line; the old files go
L=/usr/local/lib/vulnpocalypse
mv /etc/vulnpocalypse/collector.conf /etc/vulnpocalypse/agent.conf
mv $L/vulnpocalypse-collector $L/vulnpocalypse-agent
[ -f /etc/cron.d/vulnpocalypse-collector ] && mv /etc/cron.d/vulnpocalypse-collector /etc/cron.d/vulnpocalypse-agent
[ -f /etc/crontabs/root ] && sed -i 's/# vulnpocalypse-collector$/# vulnpocalypse-agent/' /etc/crontabs/root
sh $A/install.sh --update --from /tmp/from --no-send </dev/null >/tmp/update-old.log 2>&1
code=$?
check "--update from the agent names exits 0" '[ $code = 0 ]'
[ $code = 0 ] || cat /tmp/update-old.log
check "--update from the agent names: collector.conf has the settings of agent.conf" '[ "$(cksum </tmp/conf.before)" = "$(cksum </etc/vulnpocalypse/collector.conf)" ] &&
	[ "$(mode /etc/vulnpocalypse/collector.conf)" = 600 ] && [ ! -e /etc/vulnpocalypse/agent.conf ]'
check "--update from the agent names: the binary is renamed" '[ -x $L/vulnpocalypse-collector ] && [ ! -e $L/vulnpocalypse-agent ]'
check "--update from the agent names: one cron line, same time" '[ "$(sed "s/^00 03 /0 3 /" /tmp/cron.before | cksum)" = "$(cron_line | cksum)" ] && [ "$(cron_line | wc -l)" -le 1 ] &&
	[ ! -e /etc/cron.d/vulnpocalypse-agent ] && ! grep -qs "# vulnpocalypse-agent$" /etc/crontabs/root'
check "--update from the agent names: the old files are listed" '! [ -e /etc/cron.d/vulnpocalypse-collector ] || grep -q "^+ rm -f /etc/cron.d/vulnpocalypse-agent$" /tmp/update-old.log'
check "--update from the agent names: rm of agent.conf and the old binary is printed" 'grep -q "^+ rm -f /etc/vulnpocalypse/agent.conf$" /tmp/update-old.log && grep -q "^+ rm -f $L/vulnpocalypse-agent$" /tmp/update-old.log'

# a stand-in docker command: one running container of alpine:3.24.3, whose
# image "docker save" copies from /dl; binary mode then saves it and the
# image step scans it as the user vulnpocalypse
cat >/usr/local/bin/docker <<'EOF'
#!/bin/sh
case "$1 $2" in
"info "*) [ -f /tmp/docker-down ] && { echo "Cannot connect to the Docker daemon" >&2; exit 1; }; echo '["name=seccomp"]' ;;
"ps -q") echo c1 ;;
"ps --format") echo alpine:3.24.3 ;;
"inspect --format") echo '{"Name":"/app","Image":"sha256:aa","Config":{"Image":"alpine:3.24.3","User":""},"HostConfig":{"Privileged":false,"NetworkMode":"bridge","PidMode":"","CapAdd":null,"UsernsMode":""},"State":{"Pid":1},"Mounts":[],"NetworkSettings":{"Ports":{}}}' ;;
"image inspect") case $3 in -f) echo '8000000 linux/amd64' ;; *) echo '[{"Id":"sha256:aa","Created":"2026-10-01T00:00:00Z","RepoDigests":[]}]' ;; esac ;;
"save -o")
	if [ "$4" = --platform ]; then
		echo 'unknown flag: --platform' >&2
		exit 1
	fi
	cp /dl/alpine-3.24.3.tar "$3" ;;
*) exit 1 ;;
esac
EOF
chmod 755 /usr/local/bin/docker
mkdir -p /var/lib/vulnpocalypse/work/old && echo secret >/var/lib/vulnpocalypse/work/old/containers.json
/usr/local/lib/vulnpocalypse/run.sh scan --dry-run --explain --output /tmp/payload.json >/tmp/dry.log 2>/tmp/dry.err
check "dry run exits 0" '[ $? = 0 ]'
[ -s /tmp/payload.json ] || tail -n 30 /tmp/dry.log /tmp/dry.err
check "dry run prints the payload" 'grep -q "\"schema\": \"vulnpocalypse.report/v1\"" /tmp/dry.log && grep -q "^Dry run: nothing was sent" /tmp/dry.log'
/usr/local/lib/vulnpocalypse/vulnpocalypse-collector validate --schema /repo/schema/report-v1.schema.json /tmp/payload.json >/tmp/valid.log 2>&1
check "payload is valid against the schema" 'grep -q ": valid$" /tmp/valid.log'
grep -q ": valid$" /tmp/valid.log || head -n 20 /tmp/valid.log
check "host package list is not empty" 'grep -q "^Packages    host host: [1-9]" /tmp/dry.log'
check "lockfiles are listed" 'grep -q "path /repo/collector/testdata/lockfiles: [1-9]" /tmp/dry.log'
check "the image is scanned (image step) with a Docker client without --platform" 'grep -q "image alpine:3.24.3: 1[0-9] (apk" /tmp/dry.log'
check "host step as root, image and report steps as vulnpocalypse" 'grep -q "host step: user 0," /tmp/dry.err &&
	grep -q "images step: user $(id -u vulnpocalypse), group $(id -g vulnpocalypse)" /tmp/dry.err && grep -q "report step: user $(id -u vulnpocalypse)," /tmp/dry.err'
check "a work directory left by a killed run is removed" '[ ! -e /var/lib/vulnpocalypse/work ]'
check "the server name is not the host name" '! grep -q "$(uname -n)" /tmp/payload.json'
grep -E "^(Host|Packages|Checks|Payload|  [A-Z]{4,7} |            [a-z])" /tmp/dry.log | sed "s/^/     /"

# Docker installed but down: the docker checks are unknown, the image of the
# last run is sent with the error
touch /tmp/docker-down && printf '#!/bin/sh\n' >/usr/local/bin/dockerd && chmod 755 /usr/local/bin/dockerd
/usr/local/lib/vulnpocalypse/run.sh scan --dry-run --output /tmp/payload-down.json >/tmp/down.log 2>&1
check "Docker down: image sent with the error" 'grep -q "\"target\": \"alpine:3.24.3\"" /tmp/payload-down.json && grep -q "Cannot connect to the Docker daemon" /tmp/payload-down.json'
check "Docker down: docker checks unknown" 'grep -q "UNKNOWN docker.privileged: Docker is installed, but docker info failed" /tmp/down.log'
rm -f /tmp/docker-down /usr/local/bin/dockerd /usr/local/bin/docker

# collector.conf that others may write is refused; one others may read is fixed
chmod 666 /etc/vulnpocalypse/collector.conf
/usr/local/lib/vulnpocalypse/run.sh checks >/tmp/conf.log 2>&1
check "collector.conf writable by others: refused" '[ $? != 0 ] && grep -q "group or others may write" /tmp/conf.log'
chmod 644 /etc/vulnpocalypse/collector.conf
/usr/local/lib/vulnpocalypse/run.sh checks >/tmp/conf.log 2>&1
check "collector.conf readable by others: made 600" '[ $? = 0 ] && [ "$(mode /etc/vulnpocalypse/collector.conf)" = 600 ]'

case $img in rocky*:8*)
	# RHEL 8: sshd_config does not include sshd_config.d, and sshd takes the
	# crypto policy as options (run.sh adds them to sshd -T)
	rpm -i --nodeps /dl/rocky8-rpms/*.rpm >/tmp/rpm.log 2>&1 || cat /tmp/rpm.log
	ssh-keygen -A >/dev/null 2>&1
	check "rhel8: sshd_config does not have an Include line" '! grep -qi "^Include" /etc/ssh/sshd_config'
	mkdir -p /etc/ssh/sshd_config.d
	printf 'PasswordAuthentication no\n' >/etc/ssh/sshd_config.d/10-no-passwords.conf
	check "rhel8: sshd -T ignores the drop-in" '/usr/sbin/sshd -T 2>/dev/null | grep -qx "passwordauthentication yes"'
	/usr/local/lib/vulnpocalypse/run.sh checks >/tmp/rhel8.log 2>&1
	check "rhel8: the check names the drop-in sshd does not read" 'grep -q "/etc/ssh/sshd_config.d/10-no-passwords.conf:1 sets PasswordAuthentication no, but sshd does not read it" /tmp/rhel8.log'
	check "rhel8: plain sshd -T lacks the CBC ciphers of the policy" '! /usr/sbin/sshd -T 2>/dev/null | grep "^ciphers " | grep -q cbc'
	check "rhel8: run.sh reads the crypto policy (DEFAULT has CBC and SHA-1 key exchange)" 'grep -A1 "ssh.weak_algorithms" /tmp/rhel8.log | grep -q "aes256-cbc"'
	pol=/etc/crypto-policies/back-ends/opensshserver.config
	cp "$pol" /tmp/pol.bak
	printf "CRYPTO_POLICY='-oCiphers=aes256-gcm@openssh.com,chacha20-poly1305@openssh.com,aes256-ctr -oMACs=hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com -oKexAlgorithms=curve25519-sha256,diffie-hellman-group16-sha512'\n" >"$pol"
	/usr/local/lib/vulnpocalypse/run.sh checks >/tmp/rhel8b.log 2>&1
	check "rhel8: a stricter policy passes ssh.weak_algorithms" 'grep -A1 "ssh.weak_algorithms" /tmp/rhel8b.log | grep -q "^PASS"'
	cp /tmp/pol.bak "$pol"
	grep -A1 -E "ssh.(password_auth|weak_algorithms)" /tmp/rhel8.log | sed "s/^/     /"
	;;
esac

sh $A/install.sh --uninstall >/tmp/uninstall.log 2>&1
check "uninstall exits 0" '[ $? = 0 ]'
check "uninstall removed the files" '[ ! -e /etc/vulnpocalypse ] && [ ! -e /usr/local/lib/vulnpocalypse ] && [ ! -e /var/lib/vulnpocalypse ] && [ ! -e /etc/cron.d/vulnpocalypse-collector ]'
check "uninstall removed the user vulnpocalypse" '! id vulnpocalypse >/dev/null 2>&1 && ! grep -q "^vulnpocalypse:" /etc/group'
check "uninstall lists what it removed" '[ "$(grep -c "^+ rm" /tmp/uninstall.log)" -ge 3 ]'
[ -f /tmp/crontab.before ] && check "crontab is as before" '[ "$(cksum </tmp/crontab.before)" = "$(cksum </etc/crontabs/root)" ]'

# --update without an installed collector is refused
sh $A/install.sh --update --from /tmp/from </dev/null >/tmp/update-none.log 2>&1
check "--update without collector.conf is refused" '[ $? != 0 ] && grep -q "collector.conf is missing; install the collector first" /tmp/update-none.log && [ ! -e /usr/local/lib/vulnpocalypse ]'

# a wrong sum stops the install before anything is written
sed 's/^COLLECTOR_SHA256_amd64=.*/COLLECTOR_SHA256_amd64=1111111111111111111111111111111111111111111111111111111111111111/' $A/install.sh >/tmp/bad-sum.sh
VULNPOCALYPSE_KEY=$KEY sh /tmp/bad-sum.sh --from /tmp/from </dev/null >/tmp/bad.log 2>&1
check "a wrong SHA-256 fails" '[ $? != 0 ] && grep -q "SHA-256 is .*expected 1111" /tmp/bad.log'
check "a wrong SHA-256 installs nothing" '[ ! -e /etc/vulnpocalypse ] && [ ! -e /usr/local/lib/vulnpocalypse ] && [ ! -e /var/lib/vulnpocalypse ]'

case $img in debian*)
	# on a terminal without a key, install.sh signs in with the collector
	# (no network here: the sign-in fails and nothing is configured)
	{ sleep 2; printf 'web-test\n'; sleep 30; } |
		script -qec "sh $A/install.sh --from /tmp/from" /tmp/tty-signin.log >/dev/null 2>&1
	check "terminal: without a key the installer signs in" 'grep -q "Sign in to connect this server" /tmp/tty-signin.log &&
		grep -q "vulnpocalypse-collector login --url https://vulnpocalypse.invalid --name \"web-test\"" /tmp/tty-signin.log &&
		grep -q "the sign-in failed; nothing was configured" /tmp/tty-signin.log && [ ! -e /etc/vulnpocalypse/collector.conf ]'
	sh $A/install.sh --uninstall >/dev/null 2>&1
	# on a terminal with the key in VULNPOCALYPSE_KEY: the name with the host
	# name as suggestion, and the first send is asked (here answered n; Enter
	# sends it, see Docker mode below)
	{ sleep 2; printf 'web-test\n'; sleep 20; printf 'n\n'; } |
		VULNPOCALYPSE_KEY=$KEY script -qec "sh $A/install.sh --from /tmp/from" /tmp/tty.log >/dev/null 2>&1
	check "terminal: name asked" 'grep -q "Server name in the dashboard \[$(uname -n)\]" /tmp/tty.log &&
		grep -qx "KEY=$KEY" /etc/vulnpocalypse/collector.conf && grep -qx "NAME=web-test" /etc/vulnpocalypse/collector.conf'
	check "terminal: the key is not shown" '! grep -q "$KEY" /tmp/tty.log'
	check "terminal: n skips the shared scan and installs the schedule" 'grep -q "Send this report now? \[Y/n\]" /tmp/tty.log && grep -q "Report skipped." /tmp/tty.log && grep -q "run.sh send" /etc/cron.d/vulnpocalypse-collector'
	sh $A/install.sh --uninstall >/dev/null 2>&1

	# Docker mode with a stand-in docker command that records its arguments
	cat >/usr/local/bin/docker <<'EOF'
#!/bin/sh
echo "docker $*" >>/tmp/docker.calls
case "$1 $2" in
"ps --format") echo nginx:1.27.2 ;;
"image inspect") case $3 in -f) echo '8000000 linux/arm64/v8' ;; *) echo '[]' ;; esac ;;
"save -o") [ "$4 $5" = "--platform linux/arm64/v8" ] && echo tar >"$3" ;;
"run --rm")
	case "$*" in
	*" report scan "*)
		cat >/tmp/scan-parts
		printf 'Checks    test summary\nPayload    test report\n' ;;
	*" report send "*)
		cat >/tmp/send-parts
		if [ -f /tmp/send-fails ]; then
			echo "vulnpocalypse-collector: send failed: the service answered 403: The report of web-2 was not stored." >&2
			exit 1
		fi
		printf 'Checks    test summary\nPayload    test report\nSent to test service\nDashboard: https://vulnpocalypse.invalid/dashboard\n' ;;
	*) echo '{"step":"x"}' ;;
	esac ;;
esac
exit 0
EOF
	chmod 755 /usr/local/bin/docker
	# without a terminal and without --yes the first report is sent too
	printf '%s\n' "$KEY" | sh $A/install.sh --key - >/tmp/install-docker.log 2>&1
	check "docker mode: install with --key - exits 0" '[ $? = 0 ]'
	check "docker mode: without a terminal the first report is sent" 'grep -q " report send --state /keep" /tmp/docker.calls && ! grep -q "Not sent now" /tmp/install-docker.log'
	check "docker mode: MODE=docker" 'grep -qx "MODE=docker" /etc/vulnpocalypse/collector.conf'
	check "docker mode: name server-<6 hex digits> without a terminal" 'grep -Eqx "NAME=server-[0-9a-f]{6}" /etc/vulnpocalypse/collector.conf'
	check "docker mode: image pulled by digest" 'grep -q "^docker pull $IMG$" /tmp/docker.calls && grep -q "pulled by its digest" /tmp/install-docker.log'
	check "docker mode: no user vulnpocalypse" '! id vulnpocalypse >/dev/null 2>&1'
	check "docker mode: host step without network, root reads only" 'grep "^docker run --rm --name vulnpocalypse-collector-host --network none " /tmp/docker.calls | head -n1 |
		grep -q -- "--read-only --tmpfs /tmp:size=1g --cap-drop ALL --cap-add DAC_READ_SEARCH --security-opt no-new-privileges .* host --config /config/collector.conf --mode docker --root /host --input /input --time-limit 30m"'
	check "docker mode: host mounts read-only, no images, /run not mounted" 'grep "^docker run --rm --name vulnpocalypse-collector-host" /tmp/docker.calls | head -n1 |
		grep -- "-v /etc:/host/etc:ro -v /usr:/host/usr:ro -v /proc:/host/proc:ro -v /sys:/host/sys:ro -v /var/lib/dpkg:/host/var/lib/dpkg:ro" | grep -v -- "-v /run" | grep -q -- "-v /var/lib/vulnpocalypse/work/host:/input:ro"'
	check "docker mode: image step as nobody, no capabilities, no network, only the images" 'grep -q "^docker run --rm --name vulnpocalypse-collector-images --network none --user 65534:65534 --cpus 1 --memory 1g --cpu-shares 256 --pids-limit 200 --read-only --tmpfs /tmp:size=1g --cap-drop ALL --security-opt no-new-privileges -v /var/lib/vulnpocalypse/work/images:/images:ro $IMG images --input /images --time-limit 1h$" /tmp/docker.calls'
	check "docker mode: unattended install scans once and uploads directly" '[ "$(grep -c "^docker run --rm --name vulnpocalypse-collector-host " /tmp/docker.calls)" = 1 ] &&
		[ "$(grep -c "^docker run --rm --name vulnpocalypse-collector-images " /tmp/docker.calls)" = 1 ] &&
		! grep -q " report scan " /tmp/docker.calls'
	check "docker mode: report step of the send with network, no host mounts" 'grep "^docker run --rm -i --name vulnpocalypse-collector-report --network bridge --user 65534:65534" /tmp/docker.calls | grep -v -- "-v /etc" | grep -q "report send --state /keep"'
	check "docker mode: the key is not on a command line" '! grep -q "$KEY" /tmp/docker.calls'
	# on a terminal, Enter at the question sends the first report
	: >/tmp/docker.calls
	{ sleep 2; printf 'web-tty\n'; sleep 5; printf '\n'; } |
		VULNPOCALYPSE_KEY=$KEY script -qec "sh $A/install.sh" /tmp/tty-docker.log >/dev/null 2>&1
	check "terminal: Enter sends the first report" 'grep -q "Send this report now? \[Y/n\]" /tmp/tty-docker.log && grep -q " report send --state /keep" /tmp/docker.calls'
	check "docker mode: report preview runs without network" 'grep -q "^docker run --rm -i --name vulnpocalypse-collector-report --network none --user 65534:65534 .*--cap-drop ALL --security-opt no-new-privileges .*-v /var/lib/vulnpocalypse/work/keep:/keep $IMG report scan --state /keep --time-limit 30m$" /tmp/docker.calls'
	check "terminal: one host scan, one image scan and the same inputs for preview and upload" '
		[ "$(grep -c "^docker run --rm --name vulnpocalypse-collector-host " /tmp/docker.calls)" = 1 ] &&
		[ "$(grep -c "^docker run --rm --name vulnpocalypse-collector-images " /tmp/docker.calls)" = 1 ] &&
		[ "$(grep -c "^docker save -o " /tmp/docker.calls)" = 1 ] &&
		grep -q "^docker save -o .* --platform linux/arm64/v8 nginx:1.27.2$" /tmp/docker.calls &&
		cmp -s /tmp/scan-parts /tmp/send-parts && [ -s /tmp/scan-parts ]'
	check "terminal: one summary, sealing notice and upload receipt" '
		[ "$(grep -c "Checks    test summary" /tmp/tty-docker.log)" = 1 ] &&
		grep -q "seals the findings to the report key of your account" /tmp/tty-docker.log &&
		grep -q "Dashboard: https://vulnpocalypse.invalid/dashboard" /tmp/tty-docker.log'
	# a refused first report: install.sh says so, keeps the collector and exits 1
	touch /tmp/send-fails
	printf '%s\n' "$KEY" | sh $A/install.sh --key - --yes >/tmp/send-fails.log 2>&1
	code=$?
	rm -f /tmp/send-fails
	check "a refused first report: exit 1, the reason and what to do" '[ $code = 1 ] && grep -q "The report of web-2 was not stored" /tmp/send-fails.log &&
		grep -q "The first report was not sent; the lines above say why" /tmp/send-fails.log && grep -q "run.sh send$" /tmp/send-fails.log && [ -s /etc/vulnpocalypse/collector.conf ]'
	# --update from an older collector (0.2.0, named agent then): pulls the new
	# image, removes the old one, moves agent.conf, sends a report without asking
	old=ghcr.io/cdutsov/vulnpocalypse/agent:0.2.0@sha256:$(printf '%064d' 0)
	sed -i "s|^IMAGE=\${VULNPOCALYPSE_IMAGE:-.*}$|IMAGE=\${VULNPOCALYPSE_IMAGE:-$old}|" /usr/local/lib/vulnpocalypse/run.sh
	mv /etc/vulnpocalypse/collector.conf /etc/vulnpocalypse/agent.conf
	cat >/usr/local/bin/curl <<'EOF'
#!/bin/sh
printf '%s\n' "$@" >>/tmp/installer-curl.calls
[ ! -e /tmp/installer-download-fails ] || exit 22
while [ "$#" -gt 1 ]; do
	if [ "$1" = -o ]; then output=$2; shift; fi
	shift
done
[ "$1" = https://vulnpocalypse.invalid/install.sh ] && cp /repo/collector/install.sh "$output"
EOF
	chmod 755 /usr/local/bin/curl
	sed 's/^VERSION=.*/VERSION=0.0.1/' "$A/install.sh" >/tmp/saved-installer.sh
	touch /tmp/installer-download-fails
	: >/tmp/docker.calls
	sh /tmp/saved-installer.sh --update </dev/null >/tmp/update-download-failed.log 2>&1
	check "a failed installer download leaves the installation in place" '[ $? != 0 ] && [ ! -s /tmp/docker.calls ] &&
		[ -f /etc/vulnpocalypse/agent.conf ] && [ ! -e /etc/vulnpocalypse/collector.conf ]'
	rm /tmp/installer-download-fails
	: >/tmp/installer-curl.calls
	: >/tmp/docker.calls
	sh /tmp/saved-installer.sh --update --url https://uploads.invalid </dev/null >/tmp/update-docker.log 2>&1
	code=$?
	check "docker mode: --update from 0.2.0 exits 0" '[ $code = 0 ] && grep -q "^Updating the Vulnpocalypse collector from 0.2.0 to $VER in docker mode" /tmp/update-docker.log'
	[ $code = 0 ] || cat /tmp/update-docker.log
	check "docker mode: --update pulls the new image and removes the old one" 'grep -q "^docker pull $IMG$" /tmp/docker.calls && grep -q "^docker rmi $old$" /tmp/docker.calls'
	check "docker mode: --update moves agent.conf to collector.conf" 'grep -qx "MODE=docker" /etc/vulnpocalypse/collector.conf && [ ! -e /etc/vulnpocalypse/agent.conf ]'
	check "online update fetches the latest installer once from the release site" '[ "$(grep -c "^https://vulnpocalypse.invalid/install.sh$" /tmp/installer-curl.calls)" = 1 ] &&
		! grep -q "$KEY" /tmp/installer-curl.calls && grep -qx "URL=https://uploads.invalid" /etc/vulnpocalypse/collector.conf'
	check "docker mode: --update sends a report" 'grep -q " report send --state /keep" /tmp/docker.calls && grep -q "Updated to $VER; the dashboard shows the new version" /tmp/update-docker.log'
	rm /usr/local/bin/curl
	VULNPOCALYPSE_IMAGE=vulnpocalypse/collector:0.1.0 /usr/local/lib/vulnpocalypse/run.sh scan >/tmp/nodigest.log 2>&1
	check "docker mode: an image without digest is refused" '[ $? != 0 ] && grep -q "is not pinned by its digest" /tmp/nodigest.log'
	sh $A/install.sh --uninstall >/tmp/uninstall-docker.log 2>&1
	check "docker mode: uninstall removes the image" 'grep -q "^docker rmi $IMG" /tmp/docker.calls'

	# A reinstall can inherit a persistent timer stamp. Simulate systemd
	# immediately running a missed upload if the installer leaves that stamp.
	mkdir -p /run/systemd/system /etc/systemd/system /var/lib/systemd/timers
	touch /etc/systemd/system/vulnpocalypse-collector.timer
	touch /etc/systemd/system/vulnpocalypse-collector.service
	touch -t 202001010100 /var/lib/systemd/timers/stamp-vulnpocalypse-collector.timer
	cat >/usr/local/bin/systemctl <<'EOF'
#!/bin/sh
if [ "$1" = enable ] && [ -f /var/lib/systemd/timers/stamp-vulnpocalypse-collector.timer ]; then
	/usr/local/lib/vulnpocalypse/run.sh send
fi
EOF
	chmod 755 /usr/local/bin/systemctl
	: >/tmp/docker.calls
	sh $A/install.sh --mode docker --key-file /tmp/key --no-send </dev/null >/tmp/systemd-install.log 2>&1
	check "systemd reinstall succeeds" '[ $? = 0 ]'
	check "systemd pauses the timer before writing upload settings" '
		stop=$(grep -n "^+ systemctl disable --now vulnpocalypse-collector.timer$" /tmp/systemd-install.log | cut -d: -f1) &&
		write=$(grep -n "^+ write /etc/vulnpocalypse/collector.conf " /tmp/systemd-install.log | cut -d: -f1) &&
		[ "$stop" -lt "$write" ]'
	check "systemd starts the schedule after previewing the report" '
		scan=$(grep -n "^+ .*run.sh scan$" /tmp/systemd-install.log | cut -d: -f1) &&
		enable=$(grep -n "^+ systemctl enable --now vulnpocalypse-collector.timer$" /tmp/systemd-install.log | cut -d: -f1) &&
		[ "$scan" -lt "$enable" ]'
	check "systemd reinstall with --no-send clears the stamp without uploading" '
		[ ! -e /var/lib/systemd/timers/stamp-vulnpocalypse-collector.timer ] &&
		! grep -q " report send --state /keep" /tmp/docker.calls &&
		grep -qx "Persistent=true" /etc/systemd/system/vulnpocalypse-collector.timer'
	sh $A/install.sh --uninstall >/dev/null 2>&1
	rm -f /usr/local/bin/docker
	;;
esac
exit $rc
