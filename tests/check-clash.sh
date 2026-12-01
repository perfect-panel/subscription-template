#!/usr/bin/env bash
# PPANEL_BACKEND points to a backend checkout (default: sibling backend).
# Set MIHOMO_BIN to an upstream mihomo binary and optionally MIHOMO_HOME to
# a directory containing cached geodata for an offline configuration check.
set -euo pipefail
templates=$(cd "$(dirname "$0")/.." && pwd)
backend=$(cd "${PPANEL_BACKEND:-$templates/../backend}" && pwd)
binary=$(command -v "${MIHOMO_BIN:-mihomo}")
export MIHOMO_BIN="$(cd "$(dirname "$binary")" && pwd)/$(basename "$binary")"
export MIHOMO_TEMPLATE="${MIHOMO_TEMPLATE:-$templates/clash.gotmpl}"
if [[ -n "${MIHOMO_HOME:-}" ]]; then
  export MIHOMO_HOME="$(cd "$MIHOMO_HOME" && pwd)"
fi

overlay=$(mktemp)
trap 'rm "$overlay"' EXIT
pkg=internal/module/subscription/internal/render
jq -n --arg from "$backend/$pkg/mihomo_subscription_test.go" --arg to "$templates/tests/clash_test.go" \
  '{Replace:{($from):$to}}' > "$overlay"
cd "$backend"
"$MIHOMO_BIN" -v
go test -count=1 -overlay "$overlay" "./$pkg" -run '^TestClashMihomo$' -v
