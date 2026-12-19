#!/usr/bin/env bash
# Collects the licenses of everything compiled into GreenPingClient.exe: the Go
# toolchain and modules, and the npm packages bundled into the frontend.
#
#   packaging/windows/licenses.sh <dest dir>
set -euo pipefail

DEST=${1:?destination directory}
ROOT=$(cd "$(dirname "$0")/../.." && pwd)
mkdir -p "$DEST/go" "$DEST/frontend"

# copy_licenses <module dir> <output file> <title>
copy_licenses() {
  local files
  files=$(find "$1" -maxdepth 1 -type f \( -iname 'LICENSE*' -o -iname 'LICENCE*' \
    -o -iname 'COPYING*' -o -iname 'NOTICE*' -o -iname 'OFL*' -o -iname 'PATENTS*' \) | sort)
  if [[ -z "$files" ]]; then
    if [[ -n "${4:-}" ]]; then
      printf '%s\n\nLicense: %s (declared in its package.json; the package ships no license file).\n' "$3" "$4" >"$2"
      return
    fi
    echo "no license file in $1" >&2
    exit 1
  fi
  {
    echo "$3"
    echo
    for f in $files; do
      echo "----- $(basename "$f")"
      cat "$f"
      echo
    done
  } >"$2"
}

safe() { printf '%s' "$1" | tr '/@' '__'; }

cd "$ROOT"
copy_licenses "$(go env GOROOT)" "$DEST/go/go.txt" "The Go programming language $(go env GOVERSION)"
GOOS=windows GOARCH=amd64 go list -deps \
  -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' ./cmd/wgclient |
  sort -u | while read -r path version dir; do
    copy_licenses "$dir" "$DEST/go/$(safe "$path").txt" "$path $version"
  done

cd "$ROOT/frontend"
npm ls --omit=dev --all --parseable 2>/dev/null | tail -n +2 | while read -r dir; do
  name=$(node -p "require('$dir/package.json').name")
  version=$(node -p "require('$dir/package.json').version")
  # Type packages are not part of the bundle.
  [[ "$name" == @types/* || "$name" == csstype ]] && continue
  license=$(node -p "require('$dir/package.json').license || ''")
  copy_licenses "$dir" "$DEST/frontend/$(safe "$name").txt" "$name $version" "$license"
done

# Code adapted from amneziawg-windows / wireguard-windows keeps its MIT
# notice in the source files; repeat it here for the binary.
cat >"$DEST/amneziawg-windows.txt" <<'EOF'
Parts of internal/firewall are adapted from
amneziawg-windows and wireguard-windows.

Copyright (C) 2019-2021 WireGuard LLC. All Rights Reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy of
this software and associated documentation files (the "Software"), to deal in
the Software without restriction, including without limitation the rights to
use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies
of the Software, and to permit persons to whom the Software is furnished to do
so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
EOF

echo "licenses: $(find "$DEST" -type f | wc -l) files in $DEST"
