#!/usr/bin/env bash
# collector/test/sbom-equivalence.sh: shows that the minimised SBOM gives the same
# Trivy findings as the full one (PLAN.md 2.1). For each target, Trivy makes
# the full CycloneDX SBOM with the flags of the collector, the collector minimises it,
# and `trivy sbom` matches both against the local database; the findings must
# be the same. Targets: Debian, Alpine, Rocky and golang images (docker
# save), the packages of this host (/usr and the dpkg database, read-only, as
# the collector mounts them) and the lockfiles in testdata/lockfiles. The golang
# image has Go binaries, whose findings need the dependency graph that the
# minimised SBOM keeps. Run it through bin/heavy.sh. Database:
# /srv/secaudit-dev/trivy-cache, mounted read-only. Work files:
# /srv/secaudit-dev/collector-test/sbomtest.
set -euo pipefail
cd "$(dirname "$0")/.."
W=/srv/secaudit-dev/collector-test/sbomtest
TRIVY=aquasec/trivy:0.75.0@sha256:af6acf9a6b85dfe389a1941505c0ce9efef52a4719635e1a962f022a3d855daa
COLLECTOR=${COLLECTOR:-dist/vulnpocalypse-collector-$(sed -n 's/^VERSION=//p' install.sh)-linux-amd64}
# golang: an image with Go binaries (their findings need the dependency graph)
IMAGES=(debian:bookworm-20261027-slim alpine:3.24.3 rockylinux/rockylinux:9.9.20261112.0 golang:1.27.3-alpine3.24)
[[ -x $COLLECTOR ]] || { echo "build the collector first (collector/build.sh)" >&2; exit 2; }
[[ -f /srv/secaudit-dev/trivy-cache/db/trivy.db ]] || { echo "no Trivy database in /srv/secaudit-dev/trivy-cache" >&2; exit 2; }
mkdir -p "$W/tar" "$W/full" "$W/min" "$W/vuln"
rm -f "$W"/full/* "$W"/min/* "$W"/vuln/*

trivy() {
	docker run --rm --name secaudit-collector-sbomtest --cpus 1 --memory 2g --network none \
		-v "$W:/w" -v /srv/secaudit-dev/trivy-cache:/cache:ro -v "$PWD/testdata/lockfiles:/lock:ro" "$TRIVY" "$@"
}
# the flags of the collector (internal/sbom/trivy.go)
MAKE=(--cache-dir /tmp/c --format cyclonedx --quiet --offline-scan --skip-db-update --skip-java-db-update
	--skip-check-update --skip-version-check --disable-telemetry --cache-backend memory
	--skip-files '**/*.jar' --skip-files '**/*.war' --skip-files '**/*.ear' --skip-files '**/*.par')
MATCH=(--cache-dir /cache --format json --quiet --skip-db-update --skip-java-db-update --offline-scan
	--skip-version-check --disable-telemetry --cache-backend memory)

for img in "${IMAGES[@]}"; do
	n=${img//[\/:]/_}
	[[ -f $W/tar/$n.tar ]] || docker save -o "$W/tar/$n.tar" "$img"
	start=$SECONDS
	trivy image "${MAKE[@]}" --input "/w/tar/$n.tar" >"$W/full/$n.json"
	echo "$img: full SBOM in $((SECONDS - start)) s"
done
# this host, with the mounts of the collector container
start=$SECONDS
docker run --rm --name secaudit-collector-sbomtest --cpus 1 --memory 2g --network none \
	-v /usr:/host/usr:ro -v /var/lib/dpkg:/host/var/lib/dpkg:ro \
	-v /etc/os-release:/host/etc/os-release:ro -v /etc/debian_version:/host/etc/debian_version:ro \
	"$TRIVY" rootfs "${MAKE[@]}" /host >"$W/full/host.json"
echo "host: full SBOM in $((SECONDS - start)) s"
for l in node python go; do
	trivy fs "${MAKE[@]}" --pkg-types library --skip-dirs '**/node_modules' --skip-dirs '**/.git' "/lock/$l" >"$W/full/lock-$l.json"
done
for f in "$W"/full/*.json; do
	"$COLLECTOR" minimise <"$f" >"$W/min/$(basename "$f")"
done
for f in "$W"/full/*.json; do
	b=$(basename "$f")
	trivy sbom "${MATCH[@]}" "/w/full/$b" >"$W/vuln/full-$b"
	trivy sbom "${MATCH[@]}" "/w/min/$b" >"$W/vuln/min-$b"
done
python3 -I "$PWD/test/compare_findings.py" "$W" || exit 1

# Java archives: Trivy skips them (its jar reader needs the Java database), the
# collector reads pom.properties itself. The layers of the saved images must parse,
# and trivy sbom must find Log4Shell in a fat jar with log4j-core 2.14.1 inside.
for t in "$W"/tar/*.tar; do
	"$COLLECTOR" java-sbom "$t" >/dev/null 2>"$W/java-layers.log" || { cat "$W/java-layers.log"; exit 1; }
	echo "$(basename "$t"): layers read, $(cat "$W/java-layers.log")"
done
mkdir -p "$W/java"
python3 -I - "$W/java/app.jar" <<'PY'
import io, sys, zipfile
def jar(files):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for name, content in files.items():
            z.writestr(name, content)
    return b.getvalue()
inner = jar({"META-INF/maven/org.apache.logging.log4j/log4j-core/pom.properties":
             "groupId=org.apache.logging.log4j\nartifactId=log4j-core\nversion=2.14.1\n"})
with open(sys.argv[1], "wb") as f:
    f.write(jar({"META-INF/maven/com.example/app/pom.properties": "groupId=com.example\nartifactId=app\nversion=1.0.0\n",
                 "BOOT-INF/lib/log4j-core-2.14.1.jar": inner}))
PY
"$COLLECTOR" java-sbom "$W/java" >"$W/java/java.cdx.json"
trivy sbom "${MATCH[@]}" /w/java/java.cdx.json >"$W/java/vuln.json"
if jq -e '[.Results[]?.Vulnerabilities[]?.VulnerabilityID] | index("CVE-2021-44228")' "$W/java/vuln.json" >/dev/null; then
	echo "java: CVE-2021-44228 found in log4j-core 2.14.1 inside a fat jar"
else
	echo "java: CVE-2021-44228 not found"
	exit 1
fi
