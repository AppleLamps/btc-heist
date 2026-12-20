package main

import (
	"crypto/sha256"
	"hash"

	"golang.org/x/crypto/ripemd160"
)

// hash160Hasher computes RIPEMD160(SHA256(m)) reusing hash state (btcutil.Hash160
// allocates new sha256/ripemd160 objects on every call).
type hash160Hasher struct {
	ripe hash.Hash
}

func newHash160Hasher() hash160Hasher {
	return hash160Hasher{ripe: ripemd160.New()}
}

func (h *hash160Hasher) write(msg []byte, dst *addrHash) {
	sha := sha256.Sum256(msg)
	h.ripe.Reset()
	_, _ = h.ripe.Write(sha[:])
	sum := h.ripe.Sum(dst[:0])
	copy(dst[:], sum)
}