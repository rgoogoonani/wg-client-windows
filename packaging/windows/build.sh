#!/usr/bin/env bash
# Builds the Green Ping Client setup for 64-bit Windows on Linux.
#
#   VERSION=1.0.0 packaging/windows/build.sh
#
# Output in dist/: Green-Ping-Client-$VERSION-setup.exe, the OpenVPN source archive it
# bundles (GPL) and SHA256SUMS.txt.
#
# Needs: go, node/npm, makensis (nsis), msiextract (msitools), gpg, unzip,
# curl. On Ubuntu: apt-get install nsis msitools gnupg unzip.
#
# Downloads Wintun, the OpenVPN MSI and the OpenVPN source unless WINTUN_ZIP,
# OPENVPN_MSI and OPENVPN_SRC point at local copies. Every download is checked
# against a pinned SHA-256. The OpenVPN pins were taken from files whose
# OpenPGP signatures verified against the OpenVPN security key
# (openvpn-security-key.asc). To move to another OpenVPN version, set
# OPENVPN_VERSION and empty OPENVPN_SHA256 / OPENVPN_SRC_SHA256: the script
# then verifies the .asc signatures with that key and prints the new hashes
# to pin.
set -euo pipefail

: "${VERSION:?set VERSION, for example VERSION=1.0.0}"
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
HERE="$ROOT/packaging/windows"
WORK=${WORK:-"$ROOT/build/windows"}
DIST=${DIST:-"$ROOT/dist"}

WINTUN_URL=${WINTUN_URL:-https://www.wintun.net/builds/wintun-0.14.1.zip}
WINTUN_SHA256=${WINTUN_SHA256:-07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51}
OPENVPN_VERSION=${OPENVPN_VERSION:-2.7.10}
OPENVPN_URL=${OPENVPN_URL:-https://swupdate.openvpn.org/community/releases/OpenVPN-${OPENVPN_VERSION}-I001-amd64.msi}
OPENVPN_SRC_URL=${OPENVPN_SRC_URL:-https://swupdate.openvpn.org/community/releases/openvpn-${OPENVPN_VERSION}.tar.gz}
# 2.7.10, verified 2026-12-19 (signed by subkey 33DA8C9EAE0EAE8C73172C10822F6DF096D04874).
OPENVPN_SHA256=${OPENVPN_SHA256-77b20c83628280422ca04d8979ff61e5871592283231b258eec63afd1e8f3bc3}
OPENVPN_SRC_SHA256=${OPENVPN_SRC_SHA256-0584613ade97a5ab67bf3e7b99feaaf6a70d50f8a2600a66cc32ed2458d64d63}
OPENVPN_KEY_FPR=F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7

# Windows version resources and NSIS want four numbers.
NUMERIC=$(printf '%s' "$VERSION" | sed -E 's/^v//; s/[-+].*$//')
if ! printf '%s' "$NUMERIC" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+$'; then
  echo "VERSION must look like 1.2.3 (optionally with -suffix), got $VERSION" >&2
  exit 1
fi
QUAD="$NUMERIC.0"

need() { command -v "$1" >/dev/null || { echo "missing tool: $1" >&2; exit 1; }; }
for t in go npm makensis msiextract msiinfo gpg unzip curl sha256sum; do need "$t"; done

log() { printf '\n== %s\n' "$*"; }

rm -rf "$WORK"
rm -f "$DIST"/Green-Ping-Client-*-setup.exe "$DIST"/WGClient-*-setup.exe "$DIST"/openvpn-*.tar.gz "$DIST"/SHA256SUMS.txt
STAGE="$WORK/stage"
mkdir -p "$STAGE/openvpn" "$STAGE/drivers/tap-windows6" \
  "$STAGE/licenses" "$WORK/dl" "$DIST"

fetch() { # fetch <url-or-path> <dest>
  if [[ -f "$1" ]]; then cp "$1" "$2"; else curl -fsSL --retry 3 -o "$2" "$1"; fi
}

# check <file> <pinned sha256 or empty> <signature url>: the pinned hash when
# there is one, else an OpenPGP signature by the OpenVPN security key.
check() {
  local got
  got=$(sha256sum "$1" | cut -d' ' -f1)
  if [[ -n "$2" ]]; then
    [[ "$got" == "$2" ]] || { echo "$(basename "$1"): SHA-256 $got, expected $2" >&2; exit 1; }
    echo "$(basename "$1"): SHA-256 matches the pin"
    return
  fi
  local gnupg status
  gnupg=$(mktemp -d)
  GNUPGHOME="$gnupg" gpg -q --batch --import "$HERE/openvpn-security-key.asc" 2>/dev/null
  fetch "$3" "$1.asc"
  status=$(GNUPGHOME="$gnupg" gpg --batch --status-fd 1 --verify "$1.asc" "$1" 2>/dev/null || true)
  rm -rf "$gnupg"
  # VALIDSIG's last field is the primary key's fingerprint.
  if ! grep -Eq "^\[GNUPG:\] VALIDSIG .* $OPENVPN_KEY_FPR\$" <<<"$status"; then
    echo "$status" >&2
    echo "$(basename "$1"): no valid signature by the OpenVPN security key" >&2
    exit 1
  fi
  echo "$(basename "$1"): signed by the OpenVPN security key; pin SHA-256 $got"
}

log "Frontend"
(cd "$ROOT/frontend" && npm ci --no-audit --no-fund && npm run build)

log "Windows resources (icon, manifest, version)"
(cd "$HERE" && go run github.com/tc-hib/go-winres@v0.3.3 make \
  --in winres.json --out "$ROOT/cmd/wgclient/rsrc" --arch amd64 \
  --product-version "$QUAD" --file-version "$QUAD")
trap 'rm -f "$ROOT"/cmd/wgclient/rsrc_windows_*.syso' EXIT

log "GreenPingClient.exe"
(cd "$ROOT" && CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath \
  -ldflags "-s -w -H windowsgui -X github.com/rgoogoonani/wg-client-windows/internal/app.Version=$VERSION" \
  -o "$STAGE/GreenPingClient.exe" ./cmd/wgclient)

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
check "$WORK/dl/openvpn.msi" "$OPENVPN_SHA256" "${OPENVPN_MSI_ASC:-$OPENVPN_URL.asc}"
msiextract -C "$WORK/openvpn" "$WORK/dl/openvpn.msi" >/dev/null
ovpn_exe=$(find "$WORK/openvpn" -type f -iname openvpn.exe | head -n1)
[[ -n "$ovpn_exe" ]] || { echo "openvpn.exe not found in the MSI" >&2; exit 1; }
bin=$(dirname "$ovpn_exe")
cp "$bin/openvpn.exe" "$STAGE/openvpn/"
tapctl=$(find "$WORK/openvpn" -type f -iname tapctl.exe | head -n1)
[[ -n "$tapctl" ]] || { echo "tapctl.exe not found in the MSI" >&2; exit 1; }
cp "$tapctl" "$STAGE/openvpn/"
# What openvpn.exe and tapctl.exe import, plus OpenSSL's legacy provider
# (old ciphers such as BF-CBC); the service points OPENSSL_MODULES there.
for dll in libcrypto-3-x64.dll libssl-3-x64.dll libpkcs11-helper-1.dll vcruntime140.dll; do
  [[ -f "$bin/$dll" ]] || { echo "$dll not found in the MSI" >&2; exit 1; }
  cp "$bin/$dll" "$STAGE/openvpn/"
done
legacy=$(find "$WORK/openvpn" -type f -ipath '*/ssl/modules/legacy.dll' | head -n1)
[[ -n "$legacy" ]] || { echo "OpenSSL legacy provider not found in the MSI" >&2; exit 1; }
mkdir -p "$STAGE/openvpn/ssl/modules"
cp "$legacy" "$STAGE/openvpn/ssl/modules/"

# ovpn-dco comes in two builds: Win10 (Windows 10 2004 and later) and Win11
# (NetAdapterCx 2.1, build 20348 and later). Setup installs the one that fits.
for v in Win10 Win11; do
  inf=$(find "$WORK/openvpn" -type f -ipath "*/ovpn-dco/$v/ovpn-dco.inf" | head -n1)
  [[ -n "$inf" ]] || { echo "ovpn-dco $v driver not found in the MSI" >&2; exit 1; }
  mkdir -p "$STAGE/drivers/ovpn-dco/$v"
  cp "$(dirname "$inf")"/ovpn-dco.{inf,sys,cat} "$STAGE/drivers/ovpn-dco/$v/"
done

# tap-windows6 ships inside the MSI's driver installer (a custom action DLL)
# as resources; the WHQL build is the one Windows 10 and 11 load.
found=
for stream in $(msiinfo streams "$WORK/dl/openvpn.msi" | grep '^Binary\.installer\.dll'); do
  msiinfo extract "$WORK/dl/openvpn.msi" "$stream" >"$WORK/ca.dll"
  rm -rf "$WORK/ca"
  (cd "$HERE" && go run github.com/tc-hib/go-winres@v0.3.3 extract --dir "$WORK/ca" "$WORK/ca.dll") >/dev/null
  if [[ -f "$WORK/ca/RT_RCDATA_DRIVER-WHQL.SYS_0409.bin" ]]; then
    cp "$WORK/ca/RT_RCDATA_DRIVER-WHQL.INF_0409.bin" "$STAGE/drivers/tap-windows6/OemVista.inf"
    cp "$WORK/ca/RT_RCDATA_DRIVER-WHQL.SYS_0409.bin" "$STAGE/drivers/tap-windows6/tap0901.sys"
    cp "$WORK/ca/RT_RCDATA_DRIVER-WHQL.CAT_0409.bin" "$STAGE/drivers/tap-windows6/tap0901.cat"
    found=1
  fi
done
[[ -n "$found" ]] || { echo "tap-windows6 driver not found in the MSI" >&2; exit 1; }
grep -q 'tap0901.NTamd64' "$STAGE/drivers/tap-windows6/OemVista.inf" ||
  { echo "unexpected tap-windows6 INF" >&2; exit 1; }
mkdir -p "$STAGE/licenses/openvpn"
find "$WORK/openvpn" -type f \( -iname 'COPYING*' -o -iname 'license*' -o -iname 'COPYRIGHT*' \) \
  -exec cp {} "$STAGE/licenses/openvpn/" \;
cat >"$STAGE/licenses/openvpn/drivers.txt" <<EOF
Network drivers from the OpenVPN $OPENVPN_VERSION installer, unmodified:

ovpn-dco-win (drivers\\ovpn-dco): Copyright OpenVPN Inc., MIT license.
  Source: https://github.com/OpenVPN/ovpn-dco-win

tap-windows6 9.27.0 (drivers\\tap-windows6): Copyright OpenVPN Inc., GNU General
  Public License version 2.
  Source: https://github.com/OpenVPN/tap-windows6
  Binaries built with the Microsoft Windows Driver Kit; the WDK code is not
  covered by the GPL (system library exception).

openvpn.exe, tapctl.exe and the libraries in the openvpn folder are GPL-2.0
(OpenVPN, with the OpenSSL exception) and Apache-2.0 (OpenSSL); the OpenVPN
source code is published next to every Green Ping Client release.
EOF

# OpenVPN is GPL-2.0: every release carries its source next to the setup.
fetch "${OPENVPN_SRC:-$OPENVPN_SRC_URL}" "$WORK/dl/openvpn-$OPENVPN_VERSION.tar.gz"
check "$WORK/dl/openvpn-$OPENVPN_VERSION.tar.gz" "$OPENVPN_SRC_SHA256" "${OPENVPN_SRC_ASC:-$OPENVPN_SRC_URL.asc}"
cp "$WORK/dl/openvpn-$OPENVPN_VERSION.tar.gz" "$DIST/"

log "Licenses"
"$HERE/licenses.sh" "$STAGE/licenses"

log "Installer"
out="$DIST/Green-Ping-Client-$VERSION-setup.exe"
makensis -V2 -INPUTCHARSET UTF8 \
  -DVERSION="$VERSION" -DVIVERSION="$QUAD" -DSTAGE="$STAGE" -DOUTFILE="$out" \
  "$HERE/installer.nsi"
(cd "$DIST" && sha256sum -- "$(basename "$out")" "openvpn-$OPENVPN_VERSION.tar.gz" > SHA256SUMS.txt)
ls -l "$DIST"
