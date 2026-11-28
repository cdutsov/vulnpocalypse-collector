#!/usr/bin/env bash
# collector/test/units-verify.sh: checks the systemd units install.sh writes with
# `systemd-analyze verify` on this host. The units are taken from install.sh
# (the heredocs) and filled in as install.sh does; ExecStart points to a stub
# run.sh in a throwaway directory under /srv/secaudit-dev/tmp, so verify can
# check it. Nothing is installed or loaded here.
set -euo pipefail
cd "$(dirname "$0")/.."
R=$(mktemp -d /srv/secaudit-dev/tmp/units.XXXXXX)
trap 'rm -rf "$R"' EXIT
mkdir -p "$R/etc/systemd/system" "$R/usr/local/lib/vulnpocalypse"
printf '#!/bin/sh\nexit 0\n' >"$R/usr/local/lib/vulnpocalypse/run.sh"
chmod 755 "$R/usr/local/lib/vulnpocalypse/run.sh"
for u in service timer; do
	awk -v u="$u" '
		$0 ~ "^\twrite \"\\$UNIT\\." u "\" 644 <<EOF$" { on = 1; next }
		on && /^EOF$/ { exit }
		on { print }
	' install.sh | sed -e "s|\\\$LIB|$R/usr/local/lib/vulnpocalypse|g" -e 's|\$hour|3|; s|\$minute|17|' >"$R/etc/systemd/system/vulnpocalypse-collector.$u"
	echo "--- vulnpocalypse-collector.$u"
	cat "$R/etc/systemd/system/vulnpocalypse-collector.$u"
done
systemd-analyze verify "$R/etc/systemd/system/vulnpocalypse-collector.service" "$R/etc/systemd/system/vulnpocalypse-collector.timer"
echo "systemd-analyze verify: no problems"
systemd-analyze calendar '*-*-* 3:17:00' | head -n 3
