#!/usr/bin/env bash
# collector/test/install-matrix.sh: install.sh, a dry run and --uninstall in
# Debian, Ubuntu, Rocky 9, Rocky 8 and Alpine containers. Binary mode takes the downloads
# from --from (the built collector and the Trivy release tarball); systemd does not
# run in a container, so the cron path (or "no scheduler") is tested. In Debian
# a stand-in docker command also tests Docker mode. Each container: --network
# none, 1 CPU, 1 GB, removed at the end. Run it through bin/heavy.sh.
# Needs collector/dist (build.sh) and /srv/secaudit-dev/collector-test/dl/trivy_0.76.2_Linux-64bit.tar.gz.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
DL=/srv/secaudit-dev/collector-test/dl
IMAGES=${IMAGES:-debian:bookworm-20261027-slim ubuntu:noble-20261110 rockylinux/rockylinux:9.9.20261112.0 rockylinux/rockylinux:8.10.20240528 alpine:3.24.3}
[[ -f $DL/trivy_0.76.2_Linux-64bit.tar.gz ]] || { echo "missing $DL/trivy_0.76.2_Linux-64bit.tar.gz" >&2; exit 2; }
VER=$(sed -n 's/^VERSION=//p' collector/install.sh)
[[ -x collector/dist/vulnpocalypse-collector-$VER-linux-amd64 ]] || { echo "build the collector first (collector/build.sh)" >&2; exit 2; }
fail=0
for img in $IMAGES; do
	name=secaudit-collector-inst-$(echo "$img" | tr -c 'a-z0-9' '-' | cut -c1-24)
	start=$SECONDS
	docker run --rm --name "$name" --cpus 1 --memory 1g --network none \
		-v "$PWD:/repo:ro" -v "$DL:/dl:ro" "$img" sh /repo/collector/test/install-in-container.sh "$img" || fail=1
	echo "--- $img: $((SECONDS - start)) s"
done
[[ $fail == 0 ]] && echo "install matrix: all passed" || echo "install matrix: FAILED"
exit $fail
