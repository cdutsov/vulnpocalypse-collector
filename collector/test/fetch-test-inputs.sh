#!/usr/bin/env bash
# collector/test/fetch-test-inputs.sh: the downloads the collector tests need, once.
# Pulls the pinned test distro images that are not on this host yet, the
# Trivy release tarball (checked against the sum in install.sh), the
# openssh-server packages of Rocky Linux 8 (for the RHEL 8 sshd test; one
# dnf download in a throwaway container) and a docker save tar of
# alpine:3.24.3 (for the image step in binary mode), into
# /srv/secaudit-dev/collector-test/dl. Run it through bin/heavy.sh.
set -euo pipefail
cd "$(dirname "$0")/.."
DL=/srv/secaudit-dev/collector-test/dl
ROCKY8=rockylinux/rockylinux:8.10.20240528
mkdir -p "$DL"
for img in ubuntu:noble-20261110 rockylinux/rockylinux:9.9.20261112.0 $ROCKY8; do
	docker image inspect "$img" >/dev/null 2>&1 || docker pull -q "$img"
done
tgz=trivy_0.76.2_Linux-64bit.tar.gz
want=$(sed -n 's/^TRIVY_SHA256_amd64=//p' install.sh)
if [[ ! -f $DL/$tgz ]]; then
	curl -fsSL -A vulnpocalypse-dev/0.1 -o "$DL/$tgz.part" "https://github.com/aquasecurity/trivy/releases/download/v0.76.2/$tgz"
	mv "$DL/$tgz.part" "$DL/$tgz"
fi
got=$(sha256sum "$DL/$tgz" | awk '{print $1}')
[[ $got == "$want" ]] || { echo "$tgz: SHA-256 $got, install.sh expects $want" >&2; exit 1; }
if ! ls "$DL"/rocky8-rpms/openssh-server-*.rpm >/dev/null 2>&1; then
	mkdir -p "$DL/rocky8-rpms"
	docker run --rm --name secaudit-collector-dl-rocky8 --cpus 1 --memory 1g -v "$DL/rocky8-rpms:/dl" "$ROCKY8" \
		dnf -q -y install --downloadonly --downloaddir=/dl openssh-server
fi
[[ -f $DL/alpine-3.24.3.tar ]] || docker save -o "$DL/alpine-3.24.3.tar" alpine:3.24.3
echo "inputs ready: $DL/$tgz (SHA-256 matches install.sh), $(ls "$DL/rocky8-rpms" | wc -l) Rocky 8 packages, alpine-3.24.3.tar, test images pulled"
