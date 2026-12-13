#!/bin/sh
# Runs inside the container of user-install.sh, as root at first.
set -u
rc=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; rc=1; }
check() { if eval "$2"; then ok "$1"; else bad "$1"; fi; }

# a user and a stand-in crontab command (busybox crontab needs setuid root)
if command -v useradd >/dev/null; then useradd -m -d /home/alice -s /bin/sh alice; else adduser -D -h /home/alice alice; fi
cat >/usr/local/bin/crontab <<'EOF'
#!/bin/sh
f=$HOME/.crontab
case ${1:-} in
-l) [ -f "$f" ] && cat "$f" ;;
-) cat >"$f.new" && mv "$f.new" "$f" ;;
*) echo "crontab: test stand-in knows -l and -" >&2; exit 1 ;;
esac
EOF
chmod 755 /usr/local/bin/crontab
printf 'vp_test_0123456789\n' >/home/alice/key
chown alice /home/alice/key && chmod 600 /home/alice/key
as_alice() { su alice -s /bin/sh -c "cd /home/alice && $*"; }
L=/home/alice/.local/share/vulnpocalypse C=/home/alice/.config/vulnpocalypse S=/home/alice/.local/state/vulnpocalypse

sh /t/install.sh --user --from /t/from </dev/null >/tmp/root-user.log 2>&1
check "--user as root is refused" '[ $? != 0 ] && grep -q "is for an ordinary user" /tmp/root-user.log'
as_alice "sh /t/install.sh --key-file key --from /t/from </dev/null" >/tmp/no-user.log 2>&1
check "without root and without --user the installer names --user" '[ $? != 0 ] && grep -q "sh install.sh --user" /tmp/no-user.log'
as_alice "sh /t/install.sh --user --mode docker --key-file key --from /t/from </dev/null" >/tmp/docker.log 2>&1
check "--user with --mode docker is refused" '[ $? != 0 ] && grep -q "binary mode only" /tmp/docker.log'

as_alice "sh /t/install.sh --user --key-file key --url https://vulnpocalypse.invalid --name test-user --from /t/from --no-send </dev/null" >/tmp/install.log 2>&1
check "install --user succeeds" '[ $? = 0 ]' || cat /tmp/install.log
check "collector and trivy in ~/.local/share" '[ -x $L/vulnpocalypse-collector ] && [ -x $L/trivy ] && [ -x $L/run.sh ]'
check "collector.conf mode 600, owned by alice" '[ "$(stat -c "%a %U" $C/collector.conf)" = "600 alice" ]'
check "collector.conf in binary mode" 'grep -qx MODE=binary $C/collector.conf'
check "server-id is a UUID" 'grep -Eqx "[0-9a-f-]{36}" $C/server-id'
check "no system files" '[ ! -e /etc/vulnpocalypse ] && [ ! -e /usr/local/lib/vulnpocalypse ] && [ ! -e /var/lib/vulnpocalypse ] && ! grep -q "^vulnpocalypse:" /etc/passwd'
line=$(cat /home/alice/.crontab 2>/dev/null)
check "one crontab line that sends daily" '[ "$(grep -c "# vulnpocalypse-collector$" /home/alice/.crontab)" = 1 ] && echo "$line" | grep -q "VULNPOCALYPSE_CONF=$C/collector.conf VULNPOCALYPSE_STATE=$S $L/run.sh send"'
check "the hints do not say sudo" '! grep -q "sudo " /tmp/install.log'
check "the preview ran without root" 'grep -q "without root" /tmp/install.log'

as_alice "$L/run.sh scan --dry-run" >/tmp/dry.log 2>&1
check "run.sh scan --dry-run as alice" '[ $? = 0 ] && grep -q "\"without_root\": true" /tmp/dry.log && grep -q "test-user" /tmp/dry.log'
check "the dry run uses the server-id of the home directory" 'grep -q "$(cat $C/server-id)" /tmp/dry.log'
check "the work directory is gone" '[ ! -e $S/work ]'

chmod 640 $C/collector.conf
chown root $C/collector.conf
as_alice "$L/run.sh scan --dry-run" >/tmp/owner.log 2>&1
check "a collector.conf of another owner is refused" '[ $? != 0 ] && grep -q "is not owned by you" /tmp/owner.log'
chown alice $C/collector.conf && chmod 600 $C/collector.conf

before=$(cut -d' ' -f1,2 /home/alice/.crontab)
as_alice "sh /t/install.sh --user --update --from /t/from --no-send </dev/null" >/tmp/update.log 2>&1
check "--update --user succeeds" '[ $? = 0 ]' || cat /tmp/update.log
check "--update keeps the time and one line" '[ "$(cut -d" " -f1,2 /home/alice/.crontab)" = "$before" ] && [ "$(grep -c vulnpocalypse-collector /home/alice/.crontab)" = 1 ]'
check "--update keeps the key and name" 'grep -qx KEY=vp_test_0123456789 $C/collector.conf && grep -qx NAME=test-user $C/collector.conf'

printf '0 1 * * * echo other\n' >>/home/alice/.crontab
as_alice "sh /t/install.sh --user --uninstall </dev/null" >/tmp/uninstall.log 2>&1
check "--uninstall --user succeeds" '[ $? = 0 ]'
check "--uninstall removes the files" '[ ! -e $L ] && [ ! -e $C ] && [ ! -e $S ]'
check "--uninstall keeps other crontab lines" '! grep -q vulnpocalypse /home/alice/.crontab && grep -q "echo other" /home/alice/.crontab'
exit $rc
