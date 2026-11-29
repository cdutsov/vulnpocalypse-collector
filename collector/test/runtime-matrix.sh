#!/usr/bin/env bash
# collector/test/runtime-matrix.sh: the runtime part (running programs, their
# packages, replaced files, setuid-root programs) on Debian, Ubuntu, Rocky 9,
# Rocky 8 and Alpine. Each container runs the maps.txt / rpm-owners.txt block
# of read_host in run.sh (cut out of run.sh, so the test runs what ships) and
# the host step of a collector built from this checkout; runtime_check.py
# checks the report on this host. Containers: --network none, 1 CPU, 512 MB,
# removed at the end; about 20 seconds in all.
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
TOP=$PWD
IMAGES=${IMAGES:-debian:bookworm-20261027-slim ubuntu:noble-20261110 rockylinux/rockylinux:9.9.20261112.0 rockylinux/rockylinux:8.10.20240528 alpine:3.24.3}
W=$TOP/tmp/runtime-matrix
rm -rf "$W" && mkdir -p "$W/work" "$W/out" || exit 2
GO_DIR=collector bin/go.sh build -o "$W/work/vulnpocalypse-collector" ./cmd/vulnpocalypse-collector || exit 2
awk '/# the files each program of the host has loaded/ { on = 1 } on { print } on && /rm -f "\$H\/rpm-paths.txt"/ { getline; print; exit }' \
	collector/run.sh >"$W/work/block.sh"
grep -q 'rpm-owners.txt' "$W/work/block.sh" || { echo "runtime-matrix: the block was not found in run.sh" >&2; exit 2; }
cp collector/test/runtime-in-container.sh "$W/work/"
# the package that owns the program of sleep, and whether the image has
# setuid-root programs
declare -A pkg=([debian]=coreutils [ubuntu]=coreutils [rockylinux]=coreutils-single [alpine]=busybox)
declare -A setuid=([debian]=1 [ubuntu]=1 [rockylinux]=1 [alpine]=0)
fail=0
for img in $IMAGES; do
	name=$(echo "$img" | tr -c 'a-z0-9\n' '-' | cut -c1-30)
	family=${img%%[:/]*}
	docker run --rm --name "secaudit-runtime-$name" --network none --cpus 1 --memory 512m \
		-v "$W/work:/work:ro" -v "$W/out:/out" "$img" sh /work/runtime-in-container.sh "$name" ||
		{ echo "$img: the container step failed"; cat "$W/out/$name.err" 2>/dev/null; fail=1; continue; }
	python3 -I collector/test/runtime_check.py "$W/out" "$name" "${pkg[$family]}" "${setuid[$family]}" || fail=1
done
[[ $fail == 0 ]] && echo "runtime matrix: all passed" || echo "runtime matrix: FAILED"
exit $fail
