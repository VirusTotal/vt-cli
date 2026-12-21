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

	"github.com/VirusTotal/vt-cli/utils"
	vt "github.com/VirusTotal/vt-go"
	"github.com/spf13/viper"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestNewAPIClientNegotiatesPQCTLS verifies that vt-cli's API client (which
// wraps vt.NewClient and uses http.DefaultTransport) and the module's
// DefaultGODEBUG settings negotiate hybrid post-quantum TLS key exchange by
// default.
func TestNewAPIClientNegotiatesPQCTLS(t *testing.T) {
	defaultTransport, ok := http.DefaultTransport.(*http.Transport)
	require.True(t, ok, "http.DefaultTransport must be *http.Transport")
	if cfg := defaultTransport.TLSClientConfig; cfg != nil {
		assert.Empty(t, cfg.CurvePreferences, "http.DefaultTransport should not pin TLS curves")
		assert.Zero(t, cfg.MinVersion, "http.DefaultTransport should not override TLS MinVersion")
		assert.Zero(t, cfg.MaxVersion, "http.DefaultTransport should not override TLS MaxVersion")
	}

	var mu sync.Mutex
	var offeredCurves []tls.CurveID
	var negotiatedVersion uint16
	var negotiatedCurve tls.CurveID

	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			mu.Lock()
			negotiatedVersion = r.TLS.Version
			negotiatedCurve = r.TLS.CurveID
			mu.Unlock()
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"data":{}}`))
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
	if transport.TLSClientConfig == nil {
		transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	} else {
		transport.TLSClientConfig = transport.TLSClientConfig.Clone()
		transport.TLSClientConfig.RootCAs = roots
	}
	defer transport.CloseIdleConnections()

	origTransport := http.DefaultTransport
	origURL := vt.URL("")
	origAPIKey := viper.GetString("apikey")

	http.DefaultTransport = transport
	vt.SetHost(srv.URL)
	viper.Set("apikey", "test-key")
	t.Cleanup(func() {
		http.DefaultTransport = origTransport
		vt.SetHost(origURL.Scheme + "://" + origURL.Host)
		viper.Set("apikey", origAPIKey)
	})

	cli, err := utils.NewAPIClient("vt-cli-test")
	require.NoError(t, err)

	_, err = cli.Get(vt.URL("metadata"))
	require.NoError(t, err, "TLS handshake with X25519MLKEM768-only server must succeed")

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, uint16(tls.VersionTLS13), negotiatedVersion)
	assert.Equal(t, tls.X25519MLKEM768, negotiatedCurve)
	assert.True(t, slices.Contains(offeredCurves, tls.X25519MLKEM768), "ClientHello must offer X25519MLKEM768")
	assert.True(t, slices.Contains(offeredCurves, tls.SecP256r1MLKEM768), "ClientHello must offer SecP256r1MLKEM768")
	assert.True(t, slices.Contains(offeredCurves, tls.SecP384r1MLKEM1024), "ClientHello must offer SecP384r1MLKEM1024")
}
