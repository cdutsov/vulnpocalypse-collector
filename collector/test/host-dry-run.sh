#!/usr/bin/env bash
# collector/test/host-dry-run.sh: runs run.sh in Docker mode on this host as a dry
# run (nothing is sent; all three steps run with --network none). Only the
# images of IMAGES in the test collector.conf are saved. The image is the local
# build, by its digest. Output: /srv/secaudit-dev/collector-test/
#   run.out   the pretty payload and the summary
#   run.err   the --explain lines
#   payload-split.json   the payload (--output)
# The work directory is state/work (removed at the end). Runs through
# bin/heavy.sh (docker save, Trivy).
set -uo pipefail
cd "$(dirname "$0")/../.." || exit 2
OUT=${OUT:-/srv/secaudit-dev/collector-test}
mkdir -p "$OUT/state"
chmod 700 "$OUT/state"
[[ -f $OUT/collector.conf ]] || { echo "write $OUT/collector.conf first (MODE=docker, IMAGES=...)" >&2; exit 2; }
grep -q '^IMAGES=.' "$OUT/collector.conf" || { echo "set IMAGES in $OUT/collector.conf (only those images are saved)" >&2; exit 2; }
VER=$(sed -n 's/^VERSION=//p' collector/install.sh)
digest=$(docker image inspect -f '{{.Id}}' "vulnpocalypse/collector:$VER") || exit 2
start=$SECONDS
VULNPOCALYPSE_CONF=$OUT/collector.conf VULNPOCALYPSE_STATE=$OUT/state VULNPOCALYPSE_CONTAINER=secaudit-collector-run \
	VULNPOCALYPSE_IMAGE=${IMAGE:-vulnpocalypse/collector:$VER@$digest} \
	bin/heavy.sh sh collector/run.sh scan --dry-run --explain --output "$OUT/payload-split.json" >"$OUT/run.out" 2>"$OUT/run.err"
rc=$?
echo "exit $rc after $((SECONDS - start)) s (including the wait for heavy.sh)"
tail -n 40 "$OUT/run.out"
exit $rc
