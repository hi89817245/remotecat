#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")/.."
export CGO_ENABLED=0 GOARCH=amd64 GOAMD64=v1
mkdir -p dist
stage=$(mktemp -d dist/.build.XXXXXXXX)
syso=''
cleanup() {
    if [[ -n "$syso" ]]; then rm -f -- "$syso"; fi
    rm -rf -- "$stage"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

build() {
    GOOS="$1" go build -trimpath -buildvcs=false -o "$stage/$2" "./cmd/$3"
}
build linux remotecat-server remotecat-server
build linux remotecat-agent-linux-amd64 remotecat-agent

# Go needs a real .syso in the package directory. Never replace a tracked file.
syso=$(mktemp cmd/remotecat-agent/uacXXXXXXXX_windows_amd64.syso)
for variant in user admin; do
    exe=remotecat-agent-windows-amd64.exe
    if [[ "$variant" == admin ]]; then exe=remotecat-agent-windows-amd64-admin.exe; fi
    python3 scripts/manifest_pe.py generate "$variant" "$syso"
    build windows "$exe" remotecat-agent
    python3 scripts/manifest_pe.py verify "$variant" "$stage/$exe"
done
rm -f -- "$syso"
syso=''
mv -- "$stage"/* dist/
python3 -B scripts/wd_submission_pack.py
(cd dist && sha256sum -c SHA256SUMS.txt)
