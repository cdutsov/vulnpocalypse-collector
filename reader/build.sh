#!/usr/bin/env bash
set -euo pipefail
out=${1:?usage: build.sh OUTPUT-DIRECTORY}
mkdir -p "$out"
out=$(cd "$out" && pwd)
cd "$(dirname "$0")/.."
project=$PWD
data=${SECAUDIT_DATA:-/srv/secaudit-dev}
mkdir -p "$data/go-cache"
stage=$(mktemp -d "$data/go-cache/secaudit-reader.XXXXXX")
trap 'rm -rf -- "$stage"' EXIT
(cd collector && GO_ENV="GOOS=js GOARCH=wasm" "$project/bin/go.sh" build -trimpath -o "/cache/go-build/${stage##*/}/reader.wasm" ./cmd/vulnpocalypse-reader)
docker run --rm --cpus=1 --memory=256m --network none golang:1.27.3-alpine3.24 cat /usr/local/go/lib/wasm/wasm_exec.js > "$stage/wasm_exec.js"
install -m 644 reader/{manifest.json,background.js,content.js,frame.html,frame.js,panel.html,panel.css,panel.js} app/internal/web/static/findings.js "$stage/reader.wasm" "$stage/wasm_exec.js" "$out/"
