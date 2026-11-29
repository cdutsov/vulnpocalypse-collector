#!/bin/sh
# collector/test/runtime-in-container.sh NAME: runs inside a test container
# (runtime-matrix.sh). A sleep runs, and its program file is replaced the way
# a package update does it (a new file renamed over the old one); then the
# block of read_host in run.sh that writes maps.txt and rpm-owners.txt runs
# (/work/block.sh, cut out of run.sh by runtime-matrix.sh), then the host
# step of the collector, without Trivy. The report goes to /out/NAME.json.
set -u
NAME=$1
# shellcheck disable=SC2317 # has is called by the block of run.sh
has() { command -v "$1" >/dev/null 2>&1; }
sleep 300 &
pid=$!
sleep 1
real=$(readlink "/proc/$pid/exe")
cp -p "$real" "$real.new" && mv "$real.new" "$real" || exit 1
H=/tmp/in
mkdir -p "$H"
read_block() {
	# shellcheck disable=SC1091 # cut out of run.sh at test time
	. /work/block.sh
}
read_block
echo "$real" >"/out/$NAME.replaced"
/work/vulnpocalypse-collector host --root / --input "$H" --config /none/collector.conf --trivy /none/trivy --mode binary >"/out/$NAME.json" 2>"/out/$NAME.err"
rc=$?
kill "$pid" 2>/dev/null
exit $rc
