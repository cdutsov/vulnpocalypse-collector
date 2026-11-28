#!/usr/bin/env bash
# collector/build.sh [VERSION]
# Builds the static collector binaries (linux amd64 and arm64) into collector/dist/,
# writes their SHA-256 sums into dist/SHA256SUMS and install.sh, builds the
# image vulnpocalypse/collector:VERSION (amd64) and writes its digest into run.sh and
# install.sh (IMAGE=<registry>/collector:VERSION@sha256:...). Go runs through
# bin/go.sh, the image build through bin/heavy.sh (AGENTS.md).
#
# REGISTRY is where the image will be published: an owner decision, so the
# default registry.invalid/vulnpocalypse is a placeholder. The release pushes
# this same image (docker push keeps the digest of the containerd image
# store); run.sh refuses an image without a digest.
set -euo pipefail
cd "$(dirname "$0")"
V=${1:-0.3.0}
REGISTRY=${REGISTRY:-registry.invalid/vulnpocalypse}
mkdir -p dist
for arch in amd64 arm64; do
	GO_DIR=collector GO_ENV="GOARCH=$arch" ../bin/go.sh build -trimpath -ldflags "-s -w -X main.version=$V" \
		-o "dist/vulnpocalypse-collector-$V-linux-$arch" ./cmd/vulnpocalypse-collector
done
(cd dist && sha256sum "vulnpocalypse-collector-$V-linux-amd64" "vulnpocalypse-collector-$V-linux-arm64" >SHA256SUMS)
cat dist/SHA256SUMS
# the sums install.sh checks
for arch in amd64 arm64; do
	sum=$(awk -v f="vulnpocalypse-collector-$V-linux-$arch" '$2 == f { print $1 }' dist/SHA256SUMS)
	sed -i "s/^COLLECTOR_SHA256_$arch=.*/COLLECTOR_SHA256_$arch=$sum/" install.sh
done
sed -i "s/^VERSION=.*/VERSION=$V/" install.sh
../bin/heavy.sh docker build --build-arg "VERSION=$V" -t "vulnpocalypse/collector:$V" -t vulnpocalypse/collector:dev -f Dockerfile .
# the digest of the image (with the containerd image store, the id is the
# digest of its manifest)
digest=$(docker image inspect -f '{{.Id}}' "vulnpocalypse/collector:$V")
[[ $digest =~ ^sha256:[0-9a-f]{64}$ ]] || { echo "unexpected image id $digest" >&2; exit 1; }
image="$REGISTRY/collector:$V@$digest"
sed -i "s|^IMAGE=\${VULNPOCALYPSE_IMAGE:-[^}]*}|IMAGE=\${VULNPOCALYPSE_IMAGE:-$image}|" run.sh
sed -i "s|^IMAGE=[^ ]*@sha256:[0-9a-f]*\$|IMAGE=$image|" install.sh
./embed.sh
echo "image vulnpocalypse/collector:$V = $digest; run.sh and install.sh name $image"
echo "local tests: VULNPOCALYPSE_IMAGE=vulnpocalypse/collector:$V@$digest"
