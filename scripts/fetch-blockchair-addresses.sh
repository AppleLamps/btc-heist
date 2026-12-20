#!/usr/bin/env bash
# Download Blockchair balance TSV from loyce.club and build Bitcoin_addresses_LATEST.txt.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

URL="${BLOCKCHAIR_URL:-http://addresses.loyce.club/blockchair_bitcoin_addresses_and_balance_December_19_2026.tsv.gz}"
GZ="${BLOCKCHAIR_GZ:-blockchair_bitcoin_addresses_latest.tsv.gz}"
OUT="${OUT:-Bitcoin_addresses_LATEST.txt}"

if [[ "${FETCH_FORCE:-0}" == 1 ]] || [[ ! -f "$GZ" ]]; then
	echo "Downloading ${URL} -> ${GZ}..."
	curl -fL -C - -o "$GZ" "$URL"
else
	echo "Using existing ${GZ} (set FETCH_FORCE=1 to re-download)"
fi

"${ROOT}/scripts/extract-addresses-from-tsv.sh" "$GZ" "$OUT"