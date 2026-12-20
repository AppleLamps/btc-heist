package main

import (
	"bufio"
	"crypto/rand"
	"flag"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"os"
	"os/signal"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/bits-and-blooms/bloom/v3"
	btcec "github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
	bip39 "github.com/tyler-smith/go-bip39"
	"golang.org/x/exp/mmap"
)

// Injected at link time via Makefile LDFLAGS (-X).
var (
	version = "dev"
	commit  = "unknown"
)

// workerMode selects which search strategies to run.
type workerMode string

const (
	modeBoth     workerMode = "both"
	modeMnemonic workerMode = "mnemonic"
	modeRaw      workerMode = "raw"
)

// addrHash stores the raw 20-byte Hash160 of a public key, used as a compact
// map/bloom key that eliminates base58 encoding from the hot path.
type addrHash [20]byte

const (
	// bloomEstimateFallback is used when the address file cannot be scanned for
	// a line count (should not happen for normal mmap-backed files).
	bloomEstimateFallback = 100_000_000
	bloomFPRate           = 0.0001 // 0.01% false positive rate

	// mmapReadChunk is the buffer size when streaming an mmapped file by line.
	mmapReadChunk = 8 * 1024 * 1024

	logInterval  = 5 * time.Second
	matchChanBuf = 64

	// defaultAddressesPerSeed amortises the expensive PBKDF2 seed derivation
	// across multiple child addresses. Each extra derive is cheap (HMAC-SHA512
	// + point addition) compared to the 2048-round PBKDF2 in NewSeed.
	defaultAddressesPerSeed = 128

	// counterFlushInterval is how many address checks a worker accumulates
	// locally before flushing to the shared atomics, reducing contention.
	counterFlushInterval = 8_192

	// quitPollInterval is how often workers check for shutdown (hot loop runs
	// otherwise to avoid select overhead on every iteration).
	quitPollInterval = 4096

	// rawBatchSize is how many private keys each raw worker derives per inner loop.
	rawBatchSize = 32
)

var (
	keysChecked uint64
	keysMatched uint64
)

// newFastRNG returns a ChaCha8 CSPRNG seeded from crypto/rand.
// Much faster than crypto/rand for bulk random byte generation since it
// avoids per-call syscall overhead.
func newFastRNG() *mrand.ChaCha8 {
	var seed [32]byte
	if _, err := rand.Read(seed[:]); err != nil {
		panic(err)
	}
	return mrand.NewChaCha8(seed)
}

// countMmapNewlines returns the number of newline-delimited records in r.
func countMmapNewlines(r *mmap.ReaderAt) int {
	if r.Len() == 0 {
		return 0
	}
	buf := make([]byte, mmapReadChunk)
	var count int
	var off int64
	for {
		n, err := r.ReadAt(buf, off)
		if n == 0 {
			break
		}
		for _, b := range buf[:n] {
			if b == '\n' {
				count++
			}
		}
		off += int64(n)
		if err == io.EOF {
			break
		}
		if err != nil {
			return bloomEstimateFallback
		}
	}
	if count == 0 {
		return bloomEstimateFallback
	}
	// Size slightly above actual count for duplicates and skipped lines.
	return count + count/20
}

// scriptHashFromLine extracts the 20-byte script hash for a single address line.
// P2PKH (1…) and P2SH (3…) use a fast base58check path; everything else falls
// back to btcutil.DecodeAddress (e.g. bech32).
func scriptHashFromLine(line []byte, net *chaincfg.Params) (addrHash, bool) {
	line = bytesTrimLine(line)
	if len(line) == 0 {
		return addrHash{}, false
	}
	switch line[0] {
	case '1', '3':
		wantVer := byte(0x00)
		if line[0] == '3' {
			wantVer = 0x05
		}
		payload, ver, err := base58.CheckDecode(string(line))
		if err != nil || ver != wantVer || len(payload) != 20 {
			return addrHash{}, false
		}
		var h addrHash
		copy(h[:], payload)
		return h, true
	default:
		decoded, err := btcutil.DecodeAddress(string(line), net)
		if err != nil {
			return addrHash{}, false
		}
		sa := decoded.ScriptAddress()
		if len(sa) != 20 {
			return addrHash{}, false
		}
		var h addrHash
		copy(h[:], sa)
		return h, true
	}
}

func bytesTrimLine(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 && (b[len(b)-1] == '\r' || b[len(b)-1] == ' ' || b[len(b)-1] == '\t') {
		b = b[:len(b)-1]
	}
	return b
}

// forEachMmapLine invokes fn for every line in the memory-mapped file.
func forEachMmapLine(r *mmap.ReaderAt, fn func(line []byte) error) error {
	if r.Len() == 0 {
		return nil
	}
	buf := make([]byte, mmapReadChunk)
	var carry []byte
	var off int64
	for {
		n, err := r.ReadAt(buf, off)
		if n == 0 {
			break
		}
		data := buf[:n]
		if len(carry) > 0 {
			data = append(carry, data...)
			carry = carry[:0]
		}
		start := 0
		for i, b := range data {
			if b == '\n' {
				if i > start {
					if err := fn(data[start:i]); err != nil {
						return err
					}
				}
				start = i + 1
			}
		}
		if start < len(data) {
			carry = append(carry, data[start:]...)
		}
		off += int64(n)
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
	}
	if len(carry) > 0 {
		return fn(carry)
	}
	return nil
}

// loadAddresses memory-maps filename and populates a map and Bloom filter
// keyed on the raw 20-byte Hash160 extracted from each address. Using binary
// keys avoids base58 encoding in the hot path and reduces bloom hash input size.
func loadAddresses(filename string) (map[addrHash]struct{}, *bloom.BloomFilter, error) {
	r, err := mmap.Open(filename)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", filename, err)
	}
	defer r.Close()

	net := &chaincfg.MainNetParams
	estimate := countMmapNewlines(r)
	if estimate < 1 {
		estimate = 1
	}
	filter := bloom.NewWithEstimates(uint(estimate), bloomFPRate)
	publist := make(map[addrHash]struct{}, estimate)

	var skipped int
	err = forEachMmapLine(r, func(line []byte) error {
		h, ok := scriptHashFromLine(line, net)
		if !ok {
			skipped++
			return nil
		}
		publist[h] = struct{}{}
		filter.Add(h[:])
		return nil
	})
	if err != nil {
		return nil, nil, fmt.Errorf("scan %s: %w", filename, err)
	}
	if skipped > 0 {
		fmt.Printf("Skipped %d addresses that could not be decoded.\n", skipped)
	}
	return publist, filter, nil
}

// deriveHashesInto fills out (reset to len 0, capacity unchanged) with
// cap(out) Hash160 values on the BIP44 external chain (m/44'/0'/0'/0/i)
// for the given mnemonic and passphrase. Returns raw hashes instead of
// base58-encoded strings to avoid encoding overhead in the hot path.
// Reusing the backing array across calls avoids a heap allocation per seed.
//
// Cost breakdown per call:
//  1. bip39.NewSeed  — PBKDF2 (2048 × HMAC-SHA512): the dominant cost, ~1–5 ms
//  2. NewMaster + 4 hardened Derives for m/44'/0'/0'/0
//  3. n non-hardened child Derives + Hash160 (~0.05 ms each)
func deriveHashesInto(mnemonic, passphrase string, out []addrHash, net *chaincfg.Params, hasher *hash160Hasher) ([]addrHash, error) {
	seed := bip39.NewSeed(mnemonic, passphrase)

	masterKey, err := hdkeychain.NewMaster(seed, net)
	if err != nil {
		return nil, err
	}
	purpose, err := masterKey.Derive(hdkeychain.HardenedKeyStart + 44)
	if err != nil {
		return nil, err
	}
	coinType, err := purpose.Derive(hdkeychain.HardenedKeyStart + 0)
	if err != nil {
		return nil, err
	}
	account, err := coinType.Derive(hdkeychain.HardenedKeyStart + 0)
	if err != nil {
		return nil, err
	}
	external, err := account.Derive(0)
	if err != nil {
		return nil, err
	}

	n := uint32(cap(out))
	out = out[:0]
	for i := uint32(0); i < n; i++ {
		child, err := external.Derive(i)
		if err != nil {
			return out, err
		}
		pub, err := child.ECPubKey()
		if err != nil {
			return out, err
		}
		var hash addrHash
		hasher.write(pub.SerializeCompressed(), &hash)
		out = append(out, hash)
	}
	return out, nil
}

// deriveAddresses is a convenience wrapper around deriveHashesInto that returns
// base58-encoded P2PKH address strings. Used by tests and one-off callers.
func deriveAddresses(mnemonic, passphrase string, n uint32, net *chaincfg.Params) ([]string, error) {
	hasher := newHash160Hasher()
	hashes, err := deriveHashesInto(mnemonic, passphrase, make([]addrHash, 0, n), net, &hasher)
	if err != nil {
		return nil, err
	}
	addrs := make([]string, len(hashes))
	for i, h := range hashes {
		addr, err := btcutil.NewAddressPubKeyHash(h[:], net)
		if err != nil {
			return nil, err
		}
		addrs[i] = addr.EncodeAddress()
	}
	return addrs, nil
}

// worker continuously generates BIP39 mnemonics, derives BIP44 addresses, and
// checks them against the Bloom filter and address map. Each goroutine is
// independent — no locks in the hot path.
//
// Uses a ChaCha8 CSPRNG for fast entropy generation (avoids crypto/rand syscalls)
// and raw Hash160 lookups (avoids base58 encoding per address).
func worker(
	publist map[addrHash]struct{},
	filter *bloom.BloomFilter,
	matches chan<- string,
	numAddresses uint32,
	quit <-chan struct{},
) {
	net := &chaincfg.MainNetParams
	rng := newFastRNG()
	entropy := make([]byte, 16) // 128-bit entropy for 12-word BIP39 mnemonic
	hasher := newHash160Hasher()

	// Pre-allocate once; deriveHashesInto reuses the backing array every iteration.
	addrs := make([]addrHash, 0, numAddresses)

	var localChecked, localMatched uint64
	defer func() {
		atomic.AddUint64(&keysChecked, localChecked)
		atomic.AddUint64(&keysMatched, localMatched)
	}()

	iter := 0
	for {
		if iter%quitPollInterval == 0 {
			select {
			case <-quit:
				return
			default:
			}
		}
		iter++

		rng.Read(entropy)
		mnemonic, err := bip39.NewMnemonic(entropy)
		if err != nil {
			continue
		}

		addrs, err = deriveHashesInto(mnemonic, "", addrs, net, &hasher)
		if err != nil {
			continue
		}

		for _, h := range addrs {
			localChecked++
			if lookup(h, publist, filter) {
				localMatched++
				addr, _ := btcutil.NewAddressPubKeyHash(h[:], net)
				matches <- fmt.Sprintf("mnemonic=%s address=%s\n", mnemonic, addr.EncodeAddress())
			}
		}

		if localChecked >= counterFlushInterval {
			atomic.AddUint64(&keysChecked, localChecked)
			atomic.AddUint64(&keysMatched, localMatched)
			localChecked, localMatched = 0, 0
		}
	}
}

// rawKeyWorker generates random 32-byte private keys and checks the resulting
// P2PKH addresses against the address set. Both the compressed and uncompressed
// public key forms are checked because pre-HD wallets (pre-2013) commonly used
// uncompressed keys, which produce a different address from the same private key.
// Matches are reported in WIF format so the key can be imported directly into a
// wallet.
//
// Uses a ChaCha8 CSPRNG for fast key generation and raw Hash160 lookups.
// WIF and base58 encoding are deferred to match time only.
func rawKeyWorker(
	publist map[addrHash]struct{},
	filter *bloom.BloomFilter,
	matches chan<- string,
	checkUncompressed bool,
	quit <-chan struct{},
) {
	net := &chaincfg.MainNetParams
	rng := newFastRNG()
	hasher := newHash160Hasher()

	var localChecked, localMatched uint64
	defer func() {
		atomic.AddUint64(&keysChecked, localChecked)
		atomic.AddUint64(&keysMatched, localMatched)
	}()

	privBytes := make([]byte, 32)
	var hashComp, hashUncomp addrHash

	iter := 0
	for {
		if iter%quitPollInterval == 0 {
			select {
			case <-quit:
				return
			default:
			}
		}
		iter++

		for b := 0; b < rawBatchSize; b++ {
			rng.Read(privBytes)
			privKey, pubKey := btcec.PrivKeyFromBytes(privBytes)

			hasher.write(pubKey.SerializeCompressed(), &hashComp)
			localChecked++
			if lookup(hashComp, publist, filter) {
				localMatched++
				wif, _ := btcutil.NewWIF(privKey, net, true)
				addr, _ := btcutil.NewAddressPubKeyHash(hashComp[:], net)
				matches <- fmt.Sprintf("wif=%s address=%s\n", wif.String(), addr.EncodeAddress())
			}

			if checkUncompressed {
				hasher.write(pubKey.SerializeUncompressed(), &hashUncomp)
				localChecked++
				if lookup(hashUncomp, publist, filter) {
					localMatched++
					wif, _ := btcutil.NewWIF(privKey, net, false)
					addr, _ := btcutil.NewAddressPubKeyHash(hashUncomp[:], net)
					matches <- fmt.Sprintf("wif=%s address=%s\n", wif.String(), addr.EncodeAddress())
				}
			}
		}

		if localChecked >= counterFlushInterval {
			atomic.AddUint64(&keysChecked, localChecked)
			atomic.AddUint64(&keysMatched, localMatched)
			localChecked, localMatched = 0, 0
		}
	}
}

// fileWriter receives match strings from workers and appends them to keyfile.
// It also echoes each match to stdout. Running in a dedicated goroutine keeps
// all file I/O off the hot path.
func fileWriter(keyfile string, matches <-chan string, wg *sync.WaitGroup) {
	defer wg.Done()

	f, err := os.OpenFile(keyfile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		fmt.Fprintf(os.Stderr, "cannot open output file: %v\n", err)
		for range matches { // drain so workers never block
		}
		return
	}
	defer f.Close()

	w := bufio.NewWriter(f)
	for msg := range matches {
		_, _ = fmt.Fprint(w, msg)
		_ = w.Flush()
		fmt.Print(msg)
	}
}

// workerCounts returns how many raw and mnemonic workers to run.
func workerCounts(wm workerMode, cores, rawCores, mnemonicCores int) (raw, mnemonic int) {
	switch wm {
	case modeMnemonic:
		return 0, cores
	case modeRaw:
		return cores, 0
	case modeBoth:
		if rawCores > 0 || mnemonicCores > 0 {
			if rawCores < 0 || mnemonicCores < 0 {
				return 0, 0
			}
			return rawCores, mnemonicCores
		}
		// One mnemonic + one raw worker per CPU (same as legacy layout).
		return cores, cores
	default:
		return 0, 0
	}
}

// statsLogger prints throughput and totals every logInterval.
func statsLogger(quit <-chan struct{}) {
	ticker := time.NewTicker(logInterval)
	defer ticker.Stop()

	start := time.Now()
	prevCount := uint64(0)
	prevTime := start

	for {
		select {
		case <-quit:
			return
		case t := <-ticker.C:
			current := atomic.LoadUint64(&keysChecked)
			matched := atomic.LoadUint64(&keysMatched)
			rate := float64(current-prevCount) / t.Sub(prevTime).Seconds()
			fmt.Printf("[%s] %.0f keys/s  total: %d  matched: %d\n",
				t.Sub(start).Round(time.Second), rate, current, matched)
			prevCount = current
			prevTime = t
		}
	}
}

func main() {
	cores := flag.Int("c", runtime.NumCPU(), "number of CPU cores to use")
	addressFile := flag.String("f", "Bitcoin_addresses_LATEST.txt", "file containing BTC addresses")
	keyfile := flag.String("o", "found_keys.txt", "output file for found keys")
	numAddresses := flag.Uint("n", defaultAddressesPerSeed, "addresses to check per mnemonic (amortises PBKDF2 cost)")
	mode := flag.String("mode", string(modeBoth), "search mode: both, mnemonic, or raw")
	rawCores := flag.Int("raw-cores", 0, "raw-key workers in both mode (0 = auto)")
	mnemonicCores := flag.Int("mnemonic-cores", 0, "mnemonic workers in both mode (0 = auto)")
	checkUncompressed := flag.Bool("uncompressed", true, "also check uncompressed P2PKH for raw keys")
	showVersion := flag.Bool("version", false, "print version and exit")
	flag.Parse()

	if *showVersion {
		fmt.Printf("btc-heist %s (%s)\n", version, commit)
		return
	}

	wm := workerMode(*mode)
	switch wm {
	case modeBoth, modeMnemonic, modeRaw:
	default:
		fmt.Fprintf(os.Stderr, "invalid -mode %q (want both, mnemonic, or raw)\n", *mode)
		os.Exit(2)
	}

	if *cores < 1 {
		fmt.Fprintf(os.Stderr, "-c must be at least 1\n")
		os.Exit(2)
	}
	runtime.GOMAXPROCS(*cores)

	fmt.Printf("Loading %q...\n", *addressFile)
	publist, filter, err := loadAddresses(*addressFile)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
	fmt.Printf("Loaded %d addresses.\n", len(publist))

	quit := make(chan struct{})
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		<-sigs
		fmt.Println("\nShutting down…")
		close(quit)
	}()

	matches := make(chan string, matchChanBuf)

	var writerWg sync.WaitGroup
	writerWg.Add(1)
	go fileWriter(*keyfile, matches, &writerWg)

	go statsLogger(quit)

	rawWorkers, mnemonicWorkers := workerCounts(wm, *cores, *rawCores, *mnemonicCores)
	if rawWorkers+mnemonicWorkers < 1 {
		fmt.Fprintf(os.Stderr, "no workers to run (check -c / -raw-cores / -mnemonic-cores / -mode)\n")
		os.Exit(2)
	}
	fmt.Printf("Starting %d worker goroutines (%s mode: %d raw, %d mnemonic)",
		rawWorkers+mnemonicWorkers, wm, rawWorkers, mnemonicWorkers)
	if mnemonicWorkers > 0 {
		fmt.Printf(", %d addresses per mnemonic", *numAddresses)
	}
	if rawWorkers > 0 && !*checkUncompressed {
		fmt.Print(", uncompressed raw checks off")
	}
	fmt.Println(".")

	var workerWg sync.WaitGroup
	for i := 0; i < mnemonicWorkers; i++ {
		workerWg.Add(1)
		go func() {
			defer workerWg.Done()
			worker(publist, filter, matches, uint32(*numAddresses), quit)
		}()
	}
	for i := 0; i < rawWorkers; i++ {
		workerWg.Add(1)
		go func() {
			defer workerWg.Done()
			rawKeyWorker(publist, filter, matches, *checkUncompressed, quit)
		}()
	}

	workerWg.Wait()
	close(matches)
	writerWg.Wait()

	fmt.Printf("Done. Checked %d keys, matched %d.\n",
		atomic.LoadUint64(&keysChecked),
		atomic.LoadUint64(&keysMatched))
}
