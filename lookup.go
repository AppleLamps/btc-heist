package main

import "github.com/bits-and-blooms/bloom/v3"

// lookup checks h against filter then the exact address set.
func lookup(h addrHash, publist map[addrHash]struct{}, filter *bloom.BloomFilter) bool {
	if !filter.Test(h[:]) {
		return false
	}
	_, ok := publist[h]
	return ok
}