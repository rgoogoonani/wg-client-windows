#!/usr/bin/env bash
# Builds the WG Client setup for 64-bit Windows on Linux.
#
#   VERSION=1.0.0 packaging/windows/build.sh
#
# Output in dist/: WGClient-$VERSION-setup.exe, the OpenVPN source archive it
# bundles (GPL) and SHA256SUMS.txt.
#
# Needs: go, node/npm, makensis (nsis), msiextract (msitools), osslsigncode,
# unzip, curl. On Ubuntu: apt-get install nsis msitools osslsigncode unzip.
#
# Downloads Wintun and the OpenVPN MSI unless WINTUN_ZIP / OPENVPN_MSI point
# at local copies. Wintun is checked against a pinned SHA-256; OpenVPN does
# not publish hashes, so its MSI must carry a valid Authenticode signature
# from OpenVPN Inc.
set -euo pipefail

: "${VERSION:?set VERSION, for example VERSION=1.0.0}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/packaging/windows"
WORK=${WORK:-"$ROOT/build/windows"}
DIST=${DIST:-"$ROOT/dist"}
CAFILE=${CAFILE:-/etc/ssl/certs/ca-certificates.crt}

WINTUN_URL=${WINTUN_URL:-https://www.wintun.net/builds/wintun-0.14.1.zip}
WINTUN_SHA256=${WINTUN_SHA256:-07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51}
OPENVPN_VERSION=${OPENVPN_VERSION:-2.7.10}
OPENVPN_URL=${OPENVPN_URL:-https://swupdate.openvpn.org/community/releases/OpenVPN-${OPENVPN_VERSION}-I001-amd64.msi}
OPENVPN_SRC_URL=${OPENVPN_SRC_URL:-https://swupdate.openvpn.org/community/releases/openvpn-${OPENVPN_VERSION}.tar.gz}

# Windows version resources and NSIS want four numbers.
NUMERIC=$(printf '%s' "$VERSION" | sed -E 's/^v//; s/[-+].*$//')
if ! printf '%s' "$NUMERIC" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "VERSION must look like 1.2.3 (optionally with -suffix), got $VERSION" >&2
  exit 1
fi
QUAD="$NUMERIC.0"

need() { command -v "$1" >/dev/null || { echo "missing tool: $1" >&2; exit 1; }; }
for t in go npm makensis msiextract osslsigncode unzip curl sha256sum; do need "$t"; done

log() { printf '\n== %s\n' "$*"; }

rm -rf "$WORK"
rm -f "$DIST"/WGClient-*-setup.exe "$DIST"/openvpn-*.tar.gz "$DIST"/SHA256SUMS.txt
STAGE="$WORK/stage"
mkdir -p "$STAGE/openvpn" "$STAGE/drivers/ovpn-dco" "$STAGE/drivers/tap-windows6" \
  "$STAGE/licenses" "$WORK/dl" "$DIST"

fetch() { # fetch <url-or-path> <dest>
  if [[ -f "$1" ]]; then cp "$1" "$2"; else curl -fsSL --retry 3 -o "$2" "$1"; fi
}

# verify_signed <file> <expected signer CN>
verify_signed() {
  local out
  if ! out=$(osslsigncode verify -CAfile "$CAFILE" -TSA-CAfile "$CAFILE" ${SIGN_VERIFY_FLAGS:-} -in "$1" 2>&1); then
    echo "$out" >&2
    echo "signature check failed for $1" >&2
    exit 1
  fi
  # The leaf certificate is the first subject after "Signer's certificate".
  local cn
  cn=$(awk '/Signer.s certificate:/{f=1} f&&/Subject:/{print; exit}' <<<"$out" |
    sed -nE 's/.*CN ?= ?([^/,]*).*/\1/p')
  if ! grep -q "Signature verification: ok" <<<"$out" || [[ "$cn" != "$2" ]]; then
    echo "$out" >&2
    echo "$1 is not signed by $2" >&2
    exit 1
  fi
  echo "$(basename "$1"): signed by $2"
}

log "Frontend"
(cd "$ROOT/frontend" && npm ci --no-audit --no-fund && npm run build)

log "Windows resources (icon, manifest, version)"
(cd "$HERE" && go run github.com/tc-hib/go-winres@v0.3.3 make \
  --in winres.json --out "$ROOT/cmd/wgclient/rsrc" --arch amd64 \
  --product-version "$QUAD" --file-version "$QUAD")
trap 'rm -f "$ROOT"/cmd/wgclient/rsrc_windows_*.syso' EXIT

log "wgclient.exe"
(cd "$ROOT" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -H windowsgui -X github.com/rgoogoonani/wg-client-windows/internal/app.Version=$VERSION" \
  -o "$STAGE/wgclient.exe" ./cmd/wgclient)

log "Wintun"
fetch "${WINTUN_ZIP:-$WINTUN_URL}" "$WORK/dl/wintun.zip"
got=$(sha256sum "$WORK/dl/wintun.zip" | cut -d' ' -f1)
[[ "$got" == "$WINTUN_SHA256" ]] || { echo "wintun.zip hash mismatch: $got" >&2; exit 1; }
unzip -q -o "$WORK/dl/wintun.zip" -d "$WORK/wintun"
cp "$WORK/wintun/wintun/bin/amd64/wintun.dll" "$STAGE/wintun.dll"
mkdir -p "$STAGE/licenses/wintun"
cp "$WORK/wintun/wintun/LICENSE.txt" "$STAGE/licenses/wintun/LICENSE.txt"

log "OpenVPN $OPENVPN_VERSION"
fetch "${OPENVPN_MSI:-$OPENVPN_URL}" "$WORK/dl/openvpn.msi"
verify_signed "$WORK/dl/openvpn.msi" "OpenVPN Inc."
msiextract -C "$WORK/openvpn" "$WORK/dl/openvpn.msi" >/dev/null
ovpn_exe=$(find "$WORK/openvpn" -type f -iname openvpn.exe | head -n1)
[[ -n "$ovpn_exe" ]] || { echo "openvpn.exe not found in the MSI" >&2; exit 1; }
bin=$(dirname "$ovpn_exe")
cp "$bin/openvpn.exe" "$STAGE/openvpn/"
tapctl=$(find "$WORK/openvpn" -type f -iname tapctl.exe | head -n1)
[[ -n "$tapctl" ]] || { echo "tapctl.exe not found in the MSI" >&2; exit 1; }
cp "$tapctl" "$STAGE/openvpn/"
find "$bin" -maxdepth 1 -type f -iname '*.dll' -exec cp {} "$STAGE/openvpn/" \;

# copy_driver <inf name pattern> <dest>: the driver folder for amd64.
copy_driver() {
  local inf
  inf=$(find "$WORK/openvpn" -type f -iname "$1" | grep -viE 'arm64|x86|i386' | head -n1 || true)
  [[ -n "$inf" ]] || { echo "driver $1 not found in the MSI" >&2; exit 1; }
  find "$(dirname "$inf")" -maxdepth 1 -type f \( -iname '*.inf' -o -iname '*.sys' -o -iname '*.cat' \) \
    -exec cp {} "$2/" \;
}
copy_driver 'ovpn-dco.inf' "$STAGE/drivers/ovpn-dco"
copy_driver 'OemVista.inf' "$STAGE/drivers/tap-windows6"
mkdir -p "$STAGE/licenses/openvpn"
find "$WORK/openvpn" -type f \( -iname 'COPYING*' -o -iname 'license*' -o -iname 'COPYRIGHT*' \) \
  -exec cp {} "$STAGE/licenses/openvpn/" \;

# OpenVPN is GPL-2.0: every release carries its source next to the setup.
fetch "${OPENVPN_SRC:-$OPENVPN_SRC_URL}" "$DIST/openvpn-$OPENVPN_VERSION.tar.gz"
tar -tzf "$DIST/openvpn-$OPENVPN_VERSION.tar.gz" >/dev/null

log "Licenses"
"$HERE/licenses.sh" "$STAGE/licenses"

log "Installer"
out="$DIST/WGClient-$VERSION-setup.exe"
makensis -V2 -INPUTCHARSET UTF8 \
  -DVERSION="$VERSION" -DVIVERSION="$QUAD" -DSTAGE="$STAGE" -DOUTFILE="$out" \
  "$HERE/installer.nsi"
(cd "$DIST" && sha256sum -- "$(basename "$out")" "openvpn-$OPENVPN_VERSION.tar.gz" > SHA256SUMS.txt)
ls -l "$DIST"
