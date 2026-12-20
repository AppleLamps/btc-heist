#!/usr/bin/env bash
# Download loyce.club plain address list (one address per line, ready for -f).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

URL="${LOYCE_URL:-http://addresses.loyce.club/Bitcoin_addresses_LATEST.txt.gz}"
OUT="${OUT:-Bitcoin_addresses_LATEST.txt}"

echo "Downloading ${URL}..."
curl -fL "$URL" | gunzip -c >"$OUT"
echo "Saved to ${OUT} ($(wc -l <"$OUT" | tr -d ' ') addresses)"
