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

package cmd

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	"github.com/VirusTotal/vt-cli/utils"
	vt "github.com/VirusTotal/vt-go"
	grab "github.com/cavaliergopher/grab/v3"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFileDownloaderNegotiatesPQCTLS(t *testing.T) {
	downloader := newFileDownloader(&utils.APIClient{Client: vt.NewClient("test-key")})

	httpClient, ok := downloader.grab.HTTPClient.(*http.Client)
	require.True(t, ok, "grab HTTPClient must be *http.Client")
	transport, ok := httpClient.Transport.(*http.Transport)
	require.True(t, ok, "grab Transport must be *http.Transport")
	assert.Nil(t, transport.TLSClientConfig, "grab client should not override TLS defaults")

	var mu sync.Mutex
	var offeredCurves []tls.CurveID
	var negotiatedVersion uint16
	var negotiatedCurve tls.CurveID

	const payload = "pqc-download-ok"
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			mu.Lock()
			negotiatedVersion = r.TLS.Version
			negotiatedCurve = r.TLS.CurveID
			mu.Unlock()
		}
		_, _ = w.Write([]byte(payload))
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
	transport.TLSClientConfig = &tls.Config{RootCAs: roots}
	defer transport.CloseIdleConnections()

	dstPath := filepath.Join(t.TempDir(), "sample.bin")
	err := downloader.DownloadFile(srv.URL+"/sample", dstPath, func(*grab.Response) {})
	require.NoError(t, err, "download over X25519MLKEM768-only TLS 1.3 server must succeed")

	got, err := os.ReadFile(dstPath)
	require.NoError(t, err)
	assert.Equal(t, payload, string(got))

	mu.Lock()
	defer mu.Unlock()
	assert.Equal(t, uint16(tls.VersionTLS13), negotiatedVersion)
	assert.Equal(t, tls.X25519MLKEM768, negotiatedCurve)
	assert.True(t, slices.Contains(offeredCurves, tls.X25519MLKEM768), "ClientHello must offer X25519MLKEM768")
	assert.True(t, slices.Contains(offeredCurves, tls.SecP256r1MLKEM768), "ClientHello must offer SecP256r1MLKEM768")
	assert.True(t, slices.Contains(offeredCurves, tls.SecP384r1MLKEM1024), "ClientHello must offer SecP384r1MLKEM1024")
}
