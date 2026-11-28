#!/usr/bin/env bash
# collector/test/manual-matrix.sh: the commands of /install/manual, as the page
# shows them, in Debian 13, Ubuntu 24.04, Rocky 9 and Alpine containers
# (manual-in-container.sh), then `systemd-analyze verify` of the units they
# wrote, on this host. Each container: --network none, 1 CPU, 1 GB, removed
# at the end; about 10 seconds each. The page blocks come from the web test:
#
#   DUMP_DIR=/srv/secaudit-dev/dump/manual bin/test.sh ./internal/web -run TestManualPage
#   collector/test/manual-matrix.sh
#
# Needs collector/dist (collector/build.sh) and the Trivy release tarball in
# /srv/secaudit-dev/collector-test/dl (fetch-test-inputs.sh).
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
DL=/srv/secaudit-dev/collector-test/dl
M=${MANUAL_DIR:-/srv/secaudit-dev/dump/manual/manual}
IMAGES=${IMAGES:-debian:trixie-20261123-slim ubuntu:noble-20261110 rockylinux/rockylinux:9.9.20261112.0 alpine:3.24.3}
[[ -f $M/common.sh && -f $M/collector.conf ]] || { echo "missing the page blocks in $M (see the comment at the top)" >&2; exit 2; }
VER=$(sed -n 's/^VERSION=//p' collector/install.sh)
[[ -x collector/dist/vulnpocalypse-collector-$VER-linux-amd64 ]] || { echo "build the collector first (collector/build.sh)" >&2; exit 2; }
OUT=$(mktemp -d /srv/secaudit-dev/tmp/manual.XXXXXX)
# KEEP=1: keep the units and payloads the containers wrote (the path is printed)
if [[ -n ${KEEP:-} ]]; then echo "output in $OUT"; else trap 'rm -rf "$OUT"' EXIT; fi
fail=0
for img in $IMAGES; do
	tag=$(echo "$img" | tr -c 'a-z0-9' '-' | cut -c1-24)
	mkdir -p "$OUT/$tag"
	start=$SECONDS
	docker run --rm --name "secaudit-collector-manual-$tag" --cpus 1 --memory 1g --network none \
		-v "$PWD:/repo:ro" -v "$DL:/dl:ro" -v "$M:/manual:ro" -v "$OUT/$tag:/out" \
		"$img" sh /repo/collector/test/manual-in-container.sh "$img" || fail=1
	echo "--- $img: $((SECONDS - start)) s"
done
# the units that the page commands wrote, checked by systemd on this host;
# ExecStart points to a stub, so verify can check it
for d in "$OUT"/*/; do
	[[ -f $d/vulnpocalypse-collector.service ]] || continue
	R=$d/root
	mkdir -p "$R/etc/systemd/system" "$R/usr/local/lib/vulnpocalypse"
	printf '#!/bin/sh\nexit 0\n' >"$R/usr/local/lib/vulnpocalypse/run.sh" && chmod 755 "$R/usr/local/lib/vulnpocalypse/run.sh"
	sed "s|/usr/local/lib/vulnpocalypse|$R/usr/local/lib/vulnpocalypse|g" "$d/vulnpocalypse-collector.service" >"$R/etc/systemd/system/vulnpocalypse-collector.service"
	cp "$d/vulnpocalypse-collector.timer" "$R/etc/systemd/system/"
	if systemd-analyze verify "$R/etc/systemd/system/vulnpocalypse-collector.service" "$R/etc/systemd/system/vulnpocalypse-collector.timer"; then
		echo "ok   $(basename "$d"): systemd-analyze verify of the units of the page"
	else
		echo "FAIL $(basename "$d"): systemd-analyze verify"
		fail=1
	fi
done
[[ $fail == 0 ]] && echo "manual matrix: all passed" || echo "manual matrix: FAILED"
exit $fail
