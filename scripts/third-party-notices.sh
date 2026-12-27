#!/usr/bin/env bash
# Regenerates THIRD_PARTY_NOTICES from the modules actually linked into the
# released binaries, with each module's licence (and NOTICE, if any).
#   ./scripts/third-party-notices.sh > THIRD_PARTY_NOTICES
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
for target in linux/amd64 darwin/arm64 windows/amd64; do
  GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 go build -o "$tmp/c-${target%/*}" ./cmd/pantech-tunnel
done
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$tmp/e" ./cmd/pantech-tunnel-edge
mods=$(for b in "$tmp"/*; do go version -m "$b"; done | awk '$1=="dep"{print $2" "$3}' | sort -u)
echo "Third-party software in pantech-tunnel and pantech-tunnel-edge"
echo "=============================================================="
echo
echo "These programs include the following modules, each under its own licence, reproduced below."
echo
while read -r mod ver; do
  dir=$(go list -m -f '{{.Dir}}' "$mod@$ver" 2>/dev/null || go list -m -f '{{.Dir}}' "$mod")
  echo "------------------------------------------------------------------------"
  echo "$mod $ver"
  echo "------------------------------------------------------------------------"
  found=0
  for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE*; do
    [ -f "$f" ] || continue
    found=1
    echo
    cat "$f"
    echo
  done
  [ "$found" = 1 ] || echo "(no licence file found in the module; see its source repository)"
  echo
done <<<"$mods"
