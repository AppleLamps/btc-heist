#!/usr/bin/env bash
# Extract one address per line from a Blockchair-style TSV (address TAB balance).
# Skips the header row and non-address rows (e.g. Blockchair m-/d-/s- identifiers).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

usage() {
	echo "Usage: $(basename "$0") INPUT.tsv[.gz] [OUTPUT.txt]" >&2
	echo "  MIN_BALANCE=satoshis  only keep rows with balance >= this (default: 0)" >&2
	exit 2
}

[[ $# -ge 1 ]] || usage

INPUT="$1"
OUTPUT="${2:-Bitcoin_addresses_LATEST.txt}"
MIN_BALANCE="${MIN_BALANCE:-0}"

if [[ ! -f "$INPUT" ]]; then
	echo "error: input not found: $INPUT" >&2
	exit 1
fi

stream_input() {
	case "$INPUT" in
	*.gz) gzip -dc "$INPUT" ;;
	*) cat "$INPUT" ;;
	esac
}

echo "Extracting addresses from ${INPUT} -> ${OUTPUT} (min balance: ${MIN_BALANCE} sat)..."
TMP="${OUTPUT}.tmp.$$"
stream_input | awk -F'\t' -v min="$MIN_BALANCE" '
	NR == 1 { next }
	$1 ~ /^(1|3|bc1)/ && ($2 == "" || $2 + 0 >= min) { print $1 }
' >"$TMP"
mv "$TMP" "$OUTPUT"
COUNT=$(wc -l <"$OUTPUT" | tr -d ' ')
echo "Wrote ${COUNT} addresses to ${OUTPUT}"