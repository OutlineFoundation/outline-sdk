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
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

var testSecret = []byte("a shared secret for tests")

func TestDeriveIndexIsStableWithinAPeriod(t *testing.T) {
	base := time.Date(2026, 10, 14, 9, 0, 0, 0, time.UTC)
	first, err := DeriveIndex(testSecret, 5, time.Hour, base)
	require.NoError(t, err)
	later, err := DeriveIndex(testSecret, 5, time.Hour, base.Add(59*time.Minute))
	require.NoError(t, err)
	require.Equal(t, first, later, "same period yields the same index")
}

func TestDeriveIndexStaysInRange(t *testing.T) {
	base := time.Date(2026, 10, 14, 9, 0, 0, 0, time.UTC)
	for i := range 1000 {
		idx, err := DeriveIndex(testSecret, 5, time.Hour, base.Add(time.Duration(i)*time.Hour))
		require.NoError(t, err)
		require.GreaterOrEqual(t, idx, 0)
		require.Less(t, idx, 5)
	}
}

func TestDeriveIndexSpreadsAcrossEndpoints(t *testing.T) {
	base := time.Date(2026, 10, 14, 9, 0, 0, 0, time.UTC)
	counts := make([]int, 4)
	for i := range 4000 {
		idx, err := DeriveIndex(testSecret, 4, time.Hour, base.Add(time.Duration(i)*time.Hour))
		require.NoError(t, err)
		counts[idx]++
	}
	for i, c := range counts {
		require.Greater(t, c, 800, "endpoint %d chosen only %d times of 4000", i, c)
	}
}

func TestDeriveIndexDependsOnSecret(t *testing.T) {
	base := time.Date(2026, 10, 14, 9, 0, 0, 0, time.UTC)
	differs := false
	for i := range 32 {
		at := base.Add(time.Duration(i) * time.Hour)
		a, err := DeriveIndex([]byte("one"), 16, time.Hour, at)
		require.NoError(t, err)
		b, err := DeriveIndex([]byte("two"), 16, time.Hour, at)
		require.NoError(t, err)
		if a != b {
			differs = true
			break
		}
	}
	require.True(t, differs, "two secrets picked the same endpoint 32 periods in a row")
}

func TestDeriveIndexSingleEndpoint(t *testing.T) {
	idx, err := DeriveIndex(testSecret, 1, time.Hour, time.Now())
	require.NoError(t, err)
	require.Equal(t, 0, idx)
}

func TestDeriveIndexRejectsBadInput(t *testing.T) {
	_, err := DeriveIndex(testSecret, 0, time.Hour, time.Now())
	require.Error(t, err)
	_, err = DeriveIndex(nil, 3, time.Hour, time.Now())
	require.Error(t, err)
	_, err = DeriveIndexes(testSecret, 3, time.Hour, time.Now(), -1)
	require.Error(t, err)
}

func TestDeriveIndexesIsNearestFirstWithoutRepeats(t *testing.T) {
	base := time.Date(2026, 10, 14, 9, 30, 0, 0, time.UTC)
	got, err := DeriveIndexes(testSecret, 100, time.Hour, base, 2)
	require.NoError(t, err)
	current, _ := DeriveIndex(testSecret, 100, time.Hour, base)
	require.Equal(t, current, got[0], "current period comes first")
	require.LessOrEqual(t, len(got), 5)

	// Order after the first is: one back, one forward, two back, two forward.
	expectedOrder := []int{}
	seen := map[int]bool{}
	for _, offset := range []int{0, -1, 1, -2, 2} {
		idx, err := DeriveIndex(testSecret, 100, time.Hour, base.Add(time.Duration(offset)*time.Hour))
		require.NoError(t, err)
		if !seen[idx] {
			seen[idx] = true
			expectedOrder = append(expectedOrder, idx)
		}
	}
	require.Equal(t, expectedOrder, got)

	// With two endpoints and skew 2, five periods must collapse to at most two.
	got, err = DeriveIndexes(testSecret, 2, time.Hour, base, 2)
	require.NoError(t, err)
	require.LessOrEqual(t, len(got), 2)
}

func TestDeriveIndexesWithoutSkew(t *testing.T) {
	got, err := DeriveIndexes(testSecret, 7, time.Hour, time.Now(), 0)
	require.NoError(t, err)
	require.Len(t, got, 1)
}

func TestPeriodEnd(t *testing.T) {
	at := time.Date(2026, 10, 14, 9, 30, 15, 0, time.UTC)
	require.Equal(t, time.Date(2026, 10, 14, 10, 0, 0, 0, time.UTC), PeriodEnd(time.Hour, at))
	require.Equal(t, time.Date(2026, 10, 14, 9, 31, 0, 0, time.UTC), PeriodEnd(time.Minute, at))

	// The end of a period is the start of the next, not still inside it.
	end := PeriodEnd(time.Hour, at)
	require.Equal(t, end.Add(time.Hour), PeriodEnd(time.Hour, end))
}

func TestDefaultPeriodIsUsedForNonPositive(t *testing.T) {
	at := time.Date(2026, 10, 14, 9, 30, 0, 0, time.UTC)
	withDefault, err := DeriveIndex(testSecret, 50, 0, at)
	require.NoError(t, err)
	explicit, err := DeriveIndex(testSecret, 50, DefaultPeriod, at)
	require.NoError(t, err)
	require.Equal(t, explicit, withDefault)
	require.Equal(t, PeriodEnd(DefaultPeriod, at), PeriodEnd(0, at))
}

func TestPeriodIndexFloorsBeforeEpoch(t *testing.T) {
	require.Equal(t, int64(-1), periodIndex(time.Hour, time.Unix(-1800, 0)))
	require.Equal(t, int64(-1), periodIndex(time.Hour, time.Unix(-3600, 0)))
	require.Equal(t, int64(-2), periodIndex(time.Hour, time.Unix(-3601, 0)))
	require.Equal(t, int64(0), periodIndex(time.Hour, time.Unix(0, 0)))
}
