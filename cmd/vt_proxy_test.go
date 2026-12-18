package cmd

import (
	"net/http"
	"net/url"
	"testing"
)

// The proxy configured with --proxy has to apply to the HTTPS requests the CLI actually makes.
// Go's transport reads the proxy for an HTTPS request from HTTPS_PROXY or https_proxy, and does
// not fall back to http_proxy, so setting only the latter left every API call unproxied.
func TestProxyAppliesToHTTPSRequests(t *testing.T) {
	t.Setenv("http_proxy", "")
	t.Setenv("https_proxy", "")
	t.Setenv("HTTPS_PROXY", "")
	t.Setenv("HTTP_PROXY", "")
	t.Setenv("no_proxy", "")
	t.Setenv("NO_PROXY", "")

	const proxy = "http://127.0.0.1:3128"
	cmd := NewVTCommand()
	cmd.SetArgs([]string{"--proxy", proxy})
	if err := cmd.ParseFlags([]string{"--proxy", proxy}); err != nil {
		t.Fatalf("ParseFlags: %v", err)
	}
	if err := cmd.PersistentPreRunE(cmd, nil); err != nil {
		t.Fatalf("PersistentPreRunE: %v", err)
	}

	target, err := url.Parse("https://www.virustotal.com/api/v3/metadata")
	if err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodGet, target.String(), nil)
	if err != nil {
		t.Fatal(err)
	}
	// ProxyFromEnvironment is what the default transport consults for an HTTPS request. It
	// caches the environment on first use, which is this call: nothing else in this package
	// touches it.
	got, err := http.ProxyFromEnvironment(req)
	if err != nil {
		t.Fatalf("ProxyFromEnvironment: %v", err)
	}
	if got == nil || got.String() != proxy {
		t.Fatalf("an HTTPS request resolves to proxy %v, want %s: the configured proxy is not used for the API", got, proxy)
	}
}
