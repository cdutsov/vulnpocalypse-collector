#!/bin/sh
# Runs inside a throwaway test container (manual-matrix.sh): the command
# blocks of /install/manual as the page shows them (/manual, written by
# TestManualPage with DUMP_DIR), then the checks that install.sh would pass:
# the files and their modes, the sums, the user, the scheduler, a dry run
# that reads agent.conf and server-id, and removal with install.sh
# --uninstall or with the removal block of the page.
#
# Stand-ins, as there is no person, network, systemd or Docker here: sudo
# runs the command; sudoedit writes the settings block of the page with a
# test key (what a person pastes); less only checks that the file is there;
# curl copies the file of the URL from the repository (run.sh, agent/dist)
# and /dl (the Trivy release); systemctl and docker record their arguments.
set -u
img=$1
M=/manual
A=/repo/agent
LIB=/usr/local/lib/vulnpocalypse
rc=0
ok() { echo "ok   $img: $*"; }
bad() { echo "FAIL $img: $*"; rc=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }
mode() { stat -c %a "$1" 2>/dev/null; }
owner() { stat -c %u "$1" 2>/dev/null; }
KEY=vp_manual_0123456789abcdef
IMG=$(sed -n 's/^IMAGE=\([^ ]*@sha256:[0-9a-f]*\)$/\1/p' $A/install.sh)

S=/tmp/shim
mkdir -p $S
cat >$S/sudo <<'EOF'
#!/bin/sh
echo "sudo $*" >>/tmp/calls
exec "$@"
EOF
cat >$S/sudoedit <<'EOF'
#!/bin/sh
echo "sudoedit $*" >>/tmp/calls
cat /tmp/agent.conf >"$1"
EOF
cat >$S/less <<'EOF'
#!/bin/sh
[ -r "$1" ]
EOF
cat >$S/curl <<'EOF'
#!/bin/sh
for a; do url=$a; done
echo "curl $*" >>/tmp/calls
f=${url##*/}
case $url in
https://vulnpocalypse.invalid/run.sh) src=/repo/agent/run.sh ;;
https://vulnpocalypse.invalid/dl/agent/*/vulnpocalypse-agent-*) src=/repo/agent/dist/$f ;;
https://github.com/aquasecurity/trivy/releases/download/v*/trivy_*) src=/dl/$f ;;
*) echo "curl stand-in: unexpected URL $url" >&2; exit 22 ;;
esac
[ -f "$src" ] || { echo "curl: (22) The requested URL returned error: 404 ($url)" >&2; exit 22; }
cp "$src" "./$f"
EOF
cat >$S/systemctl <<'EOF'
#!/bin/sh
echo "systemctl $*" >>/tmp/calls
EOF
chmod 755 $S/*
PATH=$S:$PATH
export PATH

# the docker stand-in of Docker mode, also in /usr/local/bin: run.sh sets
# its own PATH
docker_on() {
	cat >$S/docker <<'EOF'
#!/bin/sh
echo "docker $*" >>/tmp/calls
case "$1 $2" in
"info "*) echo '["name=seccomp"]' ;;
"image inspect") echo '[]' ;;
"run --rm") echo '{}' ;;
esac
exit 0
EOF
	chmod 755 $S/docker
	cp $S/docker /usr/local/bin/docker
}

# run_pass NAME MODE SCHEDULER: steps 1 to 5 and the scheduler block of the
# page in one shell (set -e: every command must succeed), as a person runs
# them one after the other
run_pass() {
	name=$1 pmode=$2 sched=$3
	: >/tmp/calls
	sed -e "s/^KEY=YOUR_KEY\$/KEY=$KEY/" -e "s/^NAME=web-1\$/NAME=manual $name/" \
		-e "s|^PATHS=\$|PATHS=/repo/agent/testdata/lockfiles|" $M/agent.conf >/tmp/agent.conf
	# the page: "In binary mode, write MODE=binary"
	[ "$pmode" = docker ] || sed -i 's/^MODE=docker$/MODE=binary/' /tmp/agent.conf
	{
		cat $M/common.sh
		case $pmode in
		docker) cat $M/docker.sh ;;
		binary) cat $M/binary.sh $M/user.sh ;;
		alpine) cat $M/binary.sh $M/user-alpine.sh ;;
		esac
		if [ "$pmode" != docker ]; then
			# not on the page: a broken download fails the check of the page
			cat <<'EOF'
cp "vulnpocalypse-agent-$(sed -n 's/^VERSION=//p' /repo/agent/install.sh)-linux-$arch" /tmp/agent.copy
printf x >>/tmp/agent.copy
sed "s|vulnpocalypse-agent-[0-9.]*-linux-$arch\$|/tmp/agent.copy|" SHA256SUMS >/tmp/bad-sums
if grep -e "/tmp/agent.copy\$" /tmp/bad-sums | sha256sum -c >/tmp/bad-sum.log 2>&1; then echo "BROKEN DOWNLOAD PASSED"; fi
EOF
		fi
		cat $M/$sched.sh
	} >/tmp/steps-$name.sh
	(cd /tmp && sh -e /tmp/steps-$name.sh) >/tmp/steps-$name.log 2>&1
	code=$?
	check "$name: the steps of the page run without error" '[ $code = 0 ]'
	[ $code = 0 ] || { tail -n 25 /tmp/steps-$name.log; return; }
	check "$name: agent.conf is root's, mode 600, with the settings" '[ "$(mode /etc/vulnpocalypse/agent.conf)" = 600 ] && [ "$(owner /etc/vulnpocalypse/agent.conf)" = 0 ] &&
		grep -qx "KEY=$KEY" /etc/vulnpocalypse/agent.conf && grep -qx "URL=https://vulnpocalypse.invalid" /etc/vulnpocalypse/agent.conf'
	check "$name: the key is on no command line" '! grep -q "$KEY" /tmp/calls /tmp/steps-$name.log'
	check "$name: server-id is a UUID, mode 644" 'grep -Eqx "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}" /etc/vulnpocalypse/server-id &&
		[ "$(mode /etc/vulnpocalypse/server-id)" = 644 ]'
	check "$name: run.sh is the wrapper install.sh writes, mode 755" '[ "$(cksum <$A/run.sh)" = "$(cksum <$LIB/run.sh)" ] && [ "$(mode $LIB/run.sh)" = 755 ]'
	check "$name: the sum of run.sh is checked" 'grep -q "^run.sh: OK$" /tmp/steps-$name.log'
	check "$name: /var/lib/vulnpocalypse has mode 700" '[ "$(mode /var/lib/vulnpocalypse)" = 700 ]'
	check "$name: directories /etc/vulnpocalypse and $LIB have mode 755" '[ "$(mode /etc/vulnpocalypse)" = 755 ] && [ "$(mode $LIB)" = 755 ]'
	if [ "$pmode" = docker ]; then
		check "$name: the image is pulled by its digest" 'grep -qx "sudo docker pull $IMG" /tmp/calls'
		check "$name: MODE=docker, no agent binary, no user" 'grep -qx "MODE=docker" /etc/vulnpocalypse/agent.conf && [ ! -e $LIB/vulnpocalypse-agent ] && ! id vulnpocalypse >/dev/null 2>&1'
	else
		check "$name: agent and trivy installed, root's, mode 755" '[ "$(mode $LIB/vulnpocalypse-agent)" = 755 ] && [ "$(mode $LIB/trivy)" = 755 ] &&
			[ "$(owner $LIB/vulnpocalypse-agent)" = 0 ] && $LIB/trivy --version 2>/dev/null | grep -q "^Version: "'
		check "$name: both downloads pass sha256sum -c" '[ "$(grep -c ": OK$" /tmp/steps-$name.log)" = 3 ]'
		check "$name: a broken download fails sha256sum -c" '! grep -q "BROKEN DOWNLOAD PASSED" /tmp/steps-$name.log && grep -q "FAILED" /tmp/bad-sum.log'
		check "$name: the system user vulnpocalypse" 'id vulnpocalypse >/dev/null 2>&1 && [ "$(id -u vulnpocalypse)" -lt 1000 ] && [ "$(id -u vulnpocalypse)" != 0 ] &&
			grep -q "^vulnpocalypse:.*:/nonexistent:/sbin/nologin$" /etc/passwd'
	fi
	case $sched in
	systemd)
		svc=/etc/systemd/system/vulnpocalypse-agent.service tmr=/etc/systemd/system/vulnpocalypse-agent.timer
		awk '$0 ~ "^\twrite \"\\$UNIT\\.service\" 644 <<EOF$" { on = 1; next } on && /^EOF$/ { exit } on { print }' $A/install.sh |
			sed "s|\\\$LIB|$LIB|g" >/tmp/want.service
		check "$name: the service is the unit install.sh writes" '[ "$(cksum </tmp/want.service)" = "$(cksum <$svc)" ] && [ "$(mode $svc)" = 644 ]'
		check "$name: the timer runs once a day between 01:00 and 05:59" 'grep -Eqx "OnCalendar=\*-\*-\* 0[1-5]:[0-5][0-9]:00" $tmr && grep -qx "Persistent=true" $tmr'
		check "$name: daemon-reload and enable --now" 'grep -qx "sudo systemctl daemon-reload" /tmp/calls && grep -qx "sudo systemctl enable --now vulnpocalypse-agent.timer" /tmp/calls'
		cp $svc $tmr /out/
		;;
	cron)
		check "$name: the cron.d line, mode 644" 'grep -Eqx "[0-9]{1,2} [1-5] \* \* \* root $LIB/run.sh send >/dev/null 2>&1" /etc/cron.d/vulnpocalypse-agent &&
			[ "$(mode /etc/cron.d/vulnpocalypse-agent)" = 644 ]'
		;;
	cron-alpine)
		check "$name: the crontab line with its marker" '[ "$(tail -n 1 /etc/crontabs/root)" = "$(sed -n "s/^echo .\(.*vulnpocalypse-agent\). | sudo tee -a \/etc\/crontabs\/root$/\1/p" $M/cron-alpine.sh)" ] &&
			tail -n 1 /etc/crontabs/root | grep -Eq "^[0-9]{1,2} [1-5] \* \* \* $LIB/run.sh send >/dev/null 2>&1 # vulnpocalypse-agent$"'
		;;
	esac

	# step 6 of the page; then the payload, to see that agent.conf and server-id are read
	(cd /tmp && sh -e $M/look.sh) >/tmp/look-$name.log 2>&1
	code=$?
	if [ "$pmode" = docker ]; then
		check "$name: Docker mode: the host step reads the settings and the host read-only" '[ $code = 0 ] &&
			grep "^docker run --rm --name vulnpocalypse-agent-host --network none " /tmp/calls | head -n 1 |
			grep -q -- "-v /etc/vulnpocalypse/agent.conf:/config/agent.conf:ro .* $IMG host --config /config/agent.conf --mode docker --root /host"'
		check "$name: Docker mode: the key is on no docker command line" '! grep -q "$KEY" /tmp/calls'
		[ $rc = 0 ] || { echo "     exit $code; docker calls:"; grep "^docker run" /tmp/calls | cut -c1-400 | sed "s/^/     /"; tail -n 5 /tmp/look-$name.log | sed "s/^/     /"; }
		return
	fi
	check "$name: step 6 runs: a dry run, then a scan, nothing sent" '[ $code = 0 ] && grep -q "\"schema\": \"vulnpocalypse.report/v1\"" /tmp/look-$name.log &&
		grep -q "^Dry run: nothing was sent" /tmp/look-$name.log'
	[ $code = 0 ] || tail -n 20 /tmp/look-$name.log
	$LIB/run.sh scan --dry-run --output /tmp/payload.json >/dev/null 2>&1
	$LIB/vulnpocalypse-agent validate --schema /repo/schema/report-v1.schema.json /tmp/payload.json >/tmp/valid.log 2>&1
	cp /tmp/payload.json /out/payload-$name.json
	check "$name: the payload is valid against the schema" 'grep -q ": valid$" /tmp/valid.log'
	check "$name: the payload has the name and the id of the manual install" 'grep -q "\"name\": \"manual $name\"" /tmp/payload.json &&
		grep -q "\"id\": \"$(cat /etc/vulnpocalypse/server-id)\"" /tmp/payload.json'
	check "$name: the lockfiles of PATHS are listed" 'grep -q "/repo/agent/testdata/lockfiles" /tmp/payload.json'
	grep -E "^(Host|Packages|Checks|Payload) " /tmp/look-$name.log | sed "s/^/     /"

	# the server id stays when step 3 runs again
	id=$(cat /etc/vulnpocalypse/server-id)
	sh -e -c "$(grep server-id $M/common.sh)" >/dev/null 2>&1
	check "$name: step 3 again keeps the server id" '[ "$(cat /etc/vulnpocalypse/server-id)" = "$id" ]'
}

# nothing_left NAME: what a removal must leave
nothing_left() {
	check "$1: the files are gone" '[ ! -e /etc/vulnpocalypse ] && [ ! -e $LIB ] && [ ! -e /var/lib/vulnpocalypse ] &&
		[ ! -e /etc/cron.d/vulnpocalypse-agent ] && [ ! -e /etc/systemd/system/vulnpocalypse-agent.service ] && [ ! -e /etc/systemd/system/vulnpocalypse-agent.timer ]'
	check "$1: user and group vulnpocalypse are gone" '! grep -q "^vulnpocalypse:" /etc/passwd && ! grep -q "^vulnpocalypse:" /etc/group'
	[ -f /tmp/crontab.before ] && check "$1: the crontab of root is as before" '[ "$(cksum </tmp/crontab.before)" = "$(cksum </etc/crontabs/root)" ]'
}

# remove_page NAME: the removal block of the page; the lines of parts that
# are not installed fail, as the page says
remove_page() {
	sh $M/remove.sh >/tmp/remove-$1.log 2>&1
	nothing_left "$1 (removal block of the page)"
}
remove_installer() {
	sh $A/install.sh --uninstall >/tmp/uninstall-$1.log 2>&1
	check "$1: install.sh --uninstall exits 0" '[ $? = 0 ]'
	nothing_left "$1 (install.sh --uninstall)"
}

[ -f /etc/crontabs/root ] && cp /etc/crontabs/root /tmp/crontab.before
case $img in
debian*)
	mkdir -p /etc/systemd/system /etc/cron.d # systemd and cron are not in the image
	run_pass binary-systemd binary systemd
	remove_installer binary-systemd
	docker_on
	run_pass docker-cron docker cron
	remove_page docker-cron
	check "docker-cron: the removal block removes the image" 'grep -qx "sudo docker rmi $IMG" /tmp/calls'
	;;
ubuntu*)
	mkdir -p /etc/cron.d
	run_pass binary-cron binary cron
	remove_page binary-cron
	;;
rocky*)
	mkdir -p /etc/systemd/system
	run_pass binary-systemd binary systemd
	remove_page binary-systemd
	;;
alpine*)
	run_pass alpine-crontab alpine cron-alpine
	remove_page alpine-crontab
	run_pass alpine-crontab-2 alpine cron-alpine
	remove_installer alpine-crontab-2
	;;
esac
exit $rc
