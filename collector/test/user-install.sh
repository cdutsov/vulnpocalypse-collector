#!/bin/sh
# collector/test/user-install.sh COLLECTOR TRIVY: install.sh --user in a
# throwaway Alpine container without network, as the ordinary user alice.
# COLLECTOR is a collector binary for linux/amd64 (bin/go.sh build), TRIVY the
# trivy binary of the release. The test copies install.sh with the SHA-256
# sums of these two files, as collector/build.sh writes them at a release.
# Checks: the refusals (--user as root, no --user without root), the files and
# modes in the home directory, the crontab line, a dry run marked without
# root, --update keeps the time, --uninstall removes everything.
set -eu
[ $# -eq 2 ] || { echo "usage: $0 COLLECTOR TRIVY" >&2; exit 2; }
A=$(cd "$(dirname "$0")/.." && pwd)
IMAGE=${TEST_IMAGE:-alpine:3.22}
work=$(mktemp -d "${TMPDIR:-/tmp}/vp-user-install.XXXXXX")
trap 'rm -rf "$work"' EXIT
VER=$(sed -n 's/^VERSION=//p' "$A/install.sh")
TV=$(sed -n 's/^TRIVY_VERSION=\([0-9.]*\).*/\1/p' "$A/install.sh")
mkdir -p "$work/from" "$work/t"
cp "$1" "$work/from/vulnpocalypse-collector-$VER-linux-amd64"
cp "$2" "$work/t/trivy"
tar -czf "$work/from/trivy_${TV}_Linux-64bit.tar.gz" -C "$work/t" trivy
cs=$(sha256sum "$work/from/vulnpocalypse-collector-$VER-linux-amd64" | cut -d' ' -f1)
ts=$(sha256sum "$work/from/trivy_${TV}_Linux-64bit.tar.gz" | cut -d' ' -f1)
sed -e "s/^COLLECTOR_SHA256_amd64=.*/COLLECTOR_SHA256_amd64=$cs/" -e "s/^TRIVY_SHA256_amd64=.*/TRIVY_SHA256_amd64=$ts/" \
	"$A/install.sh" >"$work/install.sh"
cp "$A/test/user-install-in-container.sh" "$work/"
chmod -R a+rX "$work"
docker run --rm --name "secaudit-user-install-$$" --network none --cpus 1 --memory 1g \
	-v "$work:/t:ro" "$IMAGE" sh /t/user-install-in-container.sh
