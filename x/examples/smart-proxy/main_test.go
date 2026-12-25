// Copyright 2026 The Outline Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestSelectTestURLs(t *testing.T) {
	urls := []string{"https://example.org/a,b?size=32768", "api.example.org"}
	domains := []string{"example.org", "api.example.org"}
	var stderr strings.Builder

	got, err := selectTestURLs(urls, nil, &stderr)
	require.NoError(t, err)
	require.Equal(t, urls, got)
	require.Empty(t, stderr.String())

	got, err = selectTestURLs(nil, domains, &stderr)
	require.NoError(t, err)
	require.Equal(t, domains, got)
	require.Contains(t, stderr.String(), "--domain is deprecated")
	require.Contains(t, stderr.String(), "--test-urls")

	_, err = selectTestURLs(urls, domains, &stderr)
	require.ErrorContains(t, err, "cannot specify both --test-urls and --domain")

	_, err = selectTestURLs(nil, nil, &stderr)
	require.ErrorContains(t, err, "must specify --test-urls")
}
