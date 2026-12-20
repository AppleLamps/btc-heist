<div align="center">

# btc-heist

![Go Version](https://img.shields.io/github/go-mod/go-version/TheDen/btc-heist?style=flat-square&logo=go)
[![License](https://img.shields.io/github/license/TheDen/btc-heist?style=flat-square)](/LICENSE)

</div>
<div align="center">
Brute-forces Bitcoin wallets by generating both random BIP39 mnemonics (BIP44 HD wallets) and raw private keys (including pre-HD uncompressed keys), checking all derived addresses against a known set of funded addresses.
</div>

## Setup

### Prerequisites

- Go 1.26+
- `curl` and `gunzip` (standard on macOS/Linux)

### Download the address list

The address list is sourced from [loyce.club](http://addresses.loyce.club/) — a regularly updated dataset of all known funded Bitcoin addresses (~50 million entries).

**Plain list (default)** — one address per line, ready for `-f`:

```bash
make fetch          # same as make fetch-loyce
```

This downloads `Bitcoin_addresses_LATEST.txt.gz`, decompresses it, and writes `Bitcoin_addresses_LATEST.txt` in the project root (~1 GB uncompressed).

**Blockchair TSV with balances** — larger dump; extracts `1…`, `3…`, and `bc1…` rows into the same output file:

```bash
make fetch-blockchair
```

Uses `http://addresses.loyce.club/blockchair_bitcoin_addresses_and_balance_December_19_2026.tsv.gz` by default (`BLOCKCHAIR_URL` to override). The `.tsv.gz` is kept as `blockchair_bitcoin_addresses_latest.tsv.gz` (gitignored). Re-download with `FETCH_FORCE=1 make fetch-blockchair`.

**Already have the Blockchair `.tsv.gz`?**

```bash
make extract-addresses FILE=blockchair_bitcoin_addresses_and_balance_December_19_2026.tsv.gz
# or
./scripts/extract-addresses-from-tsv.sh path/to/file.tsv.gz Bitcoin_addresses_LATEST.txt
```

Optional `MIN_BALANCE=100000000` (satoshis) skips lower-balance rows during extract.

Loading the address file into the Bloom filter and map at startup takes a few seconds on modern hardware (longer for the Blockchair set).

### Download a prebuilt binary

Grab the latest release for your platform from
[GitHub Releases](https://github.com/TheDen/btc-heist/releases/latest).

### Or Build

```bash
make build
```

The binary is written to `bin/btc-heist`.

## Running

```bash
./bin/btc-heist
```

By default it uses all available CPU cores, runs both BIP39 mnemonic search and raw private-key search, and checks 50 derived addresses per mnemonic. Progress is printed every 5 seconds:

```
[5s] 42301 keys/s  total: 211505  matched: 0
```

## Options

```
  -c int        number of CPU cores to use (default: all cores)
  -f string     file containing BTC addresses (default: Bitcoin_addresses_LATEST.txt)
  -mode string  search mode: both, mnemonic, or raw (default: both)
  -n uint       addresses to check per mnemonic (default: 50)
  -o string     output file for found keys (default: found_keys.txt)
  -version      print version and exit
```

Use `-mode mnemonic` or `-mode raw` when you want to dedicate all worker goroutines to one strategy (roughly doubles throughput for that path vs splitting workers across both).

## Output

Matches are appended to `found_keys.txt`. BIP39 wallet matches are written as:

```
mnemonic=<words> address=<address>
```

Raw private key matches are written as:

```
wif=<WIF-encoded-key> address=<address>
```
