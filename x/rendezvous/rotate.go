// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//      http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package rendezvous

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// DefaultPeriod is how long a derived choice stays current by default.
const DefaultPeriod = time.Hour

// endpointKeyInfo separates the endpoint key from the frame key derived from
// the same secret.
const endpointKeyInfo = "outline-rendezvous/v1 endpoint key"

// endpointLabel is prefixed to the period index before the MAC, so the MAC
// cannot be repurposed as a MAC over anything else.
const endpointLabel = "outline-rendezvous/v1 endpoint"

// DeriveIndex returns which of n endpoints a client should contact during the
// period containing t.
//
// Every endpoint listens all the time, on an ordinary static address on any
// host; only the client's choice rotates. A censor observing one period learns
// one endpoint, and blocking it stops working at the next period. Adding an
// endpoint means running the same server on another cheap host, which needs
// no control over address space. With a single endpoint the index is always
// 0 and nothing rotates.
//
// Both sides use the same list in the same order. n must be at least 1.
func DeriveIndex(secret []byte, n int, period time.Duration, t time.Time) (int, error) {
	if period <= 0 {
		period = DefaultPeriod
	}

	if n < 1 {
		return 0, fmt.Errorf("rendezvous: need at least one endpoint, got %d", n)
	}

	if len(secret) == 0 {
		return 0, errors.New("rendezvous: empty secret")
	}

	key, err := hkdf.Key(sha256.New, secret, nil, endpointKeyInfo, 32)
	if err != nil {
		return 0, fmt.Errorf("rendezvous: derive endpoint key: %w", err)
	}

	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(endpointLabel))

	var indexBytes [8]byte
	binary.BigEndian.PutUint64(indexBytes[:], uint64(periodIndex(period, t)))
	mac.Write(indexBytes[:])
	sum := mac.Sum(nil)

	// The bias from reducing a 64-bit value modulo n is below 2^-50 for any
	// list that fits in memory.
	return int(binary.BigEndian.Uint64(sum[:8]) % uint64(n)), nil
}

// DeriveIndexes returns the endpoint indexes valid within skew periods of t,
// nearest first and without repeats: the period containing t, then one period
// back, one forward, and so on.
//
// A client tries them in order so a clock that disagrees with the server's by
// up to skew periods still finds it, and never tries the same endpoint twice.
// Nearest-first matters: the first index is the one a correct clock produces,
// so an in-sync client pays nothing.
func DeriveIndexes(secret []byte, n int, period time.Duration, t time.Time, skew int) ([]int, error) {
	if period <= 0 {
		period = DefaultPeriod
	}

	if skew < 0 {
		return nil, fmt.Errorf("rendezvous: negative skew %d", skew)
	}

	seen := make(map[int]bool, 2*skew+1)
	indexes := make([]int, 0, 2*skew+1)

	for _, offset := range skewOffsets(skew) {
		i, err := DeriveIndex(secret, n, period, t.Add(time.Duration(offset)*period))
		if err != nil {
			return nil, err
		}

		if !seen[i] {
			seen[i] = true
			indexes = append(indexes, i)
		}
	}

	return indexes, nil
}

func skewOffsets(skew int) []int {
	offsets := make([]int, 0, 2*skew+1)
	offsets = append(offsets, 0)

	for i := 1; i <= skew; i++ {
		offsets = append(offsets, -i, i)
	}

	return offsets
}

// PeriodEnd returns when the period containing t ends, which is when a
// client's derived choice changes.
func PeriodEnd(period time.Duration, t time.Time) time.Time {
	if period <= 0 {
		period = DefaultPeriod
	}

	return time.Unix(0, (periodIndex(period, t)+1)*int64(period)).UTC()
}

// periodIndex numbers periods from the Unix epoch, flooring toward negative
// infinity so times before the epoch do not fold onto times after it.
func periodIndex(period time.Duration, t time.Time) int64 {
	nanos := t.UnixNano()
	p := int64(period)
	index := nanos / p

	if nanos%p < 0 {
		index--
	}

	return index
}
