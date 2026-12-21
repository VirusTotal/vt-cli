// Copyright © 2026 The VirusTotal CLI authors. All Rights Reserved.
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package utils_test

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDefaultTransportNegotiatesPQCTLS(t *testing.T) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok, "http.DefaultTransport must be *http.Transport")
	assert.Nil(t, defaultTransport.TLSClientConfig, "http.DefaultTransport should not override TLS defaults")

	var mu sync.Mutex
	var offeredCurves []tls.CurveID

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		GetConfigForClient: func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
			mu.Lock()
			offeredCurves = append([]tls.CurveID(nil), hello.SupportedCurves...)
			mu.Unlock()
			return nil, nil
		},
	}
	srv.StartTLS()
	defer srv.Close()

	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())

	transport := defaultTransport.Clone()
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	defer transport.CloseIdleConnections()

	client := &http.Client{Transport: transport}
	resp, err := client.Get(srv.URL)
	require.NoError(t, err, "TLS handshake with X25519MLKEM768-only server must succeed")
	defer resp.Body.Close()

	require.NotNil(t, resp.TLS)
	assert.Equal(t, uint16(tls.VersionTLS13), resp.TLS.Version)
	assert.Equal(t, tls.X25519MLKEM768, resp.TLS.CurveID)

	mu.Lock()
	defer mu.Unlock()
	assert.True(t, slices.Contains(offeredCurves, tls.X25519MLKEM768), "ClientHello must offer X25519MLKEM768")
	assert.True(t, slices.Contains(offeredCurves, tls.SecP256r1MLKEM768), "ClientHello must offer SecP256r1MLKEM768")
	assert.True(t, slices.Contains(offeredCurves, tls.SecP384r1MLKEM1024), "ClientHello must offer SecP384r1MLKEM1024")
}
