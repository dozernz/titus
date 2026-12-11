package netpolicy

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func offline(t *testing.T) {
	t.Helper()
	GuardDefaultTransport()
	t.Setenv(EnvVar, "")
	SetOnline(false)
	t.Cleanup(func() { SetOnline(false) })
}

func TestRequire(t *testing.T) {
	offline(t)
	err := Require("--validate")
	if !errors.Is(err, ErrDisabled) {
		t.Fatalf("offline Require = %v, want ErrDisabled", err)
	}
	if want := "pass --online or set TITUS_ONLINE=1 to use --validate"; !strings.Contains(err.Error(), want) {
		t.Fatalf("error %q does not contain %q", err, want)
	}

	SetOnline(true)
	if err := Require("--validate"); err != nil {
		t.Fatalf("Require with SetOnline(true) = %v", err)
	}
	SetOnline(false)
	t.Setenv(EnvVar, "1")
	if err := Require("--validate"); err != nil {
		t.Fatalf("Require with %s=1 = %v", EnvVar, err)
	}
	t.Setenv(EnvVar, "0")
	if Online() {
		t.Fatalf("%s=0 must stay offline", EnvVar)
	}
}

func TestDefaultTransportRefusesToDialOffline(t *testing.T) {
	offline(t)
	// 192.0.2.1 is TEST-NET-1: never routed, and never dialled here.
	_, err := http.DefaultClient.Get("http://192.0.2.1/")
	if !errors.Is(err, ErrDisabled) {
		t.Fatalf("offline GET = %v, want ErrDisabled", err)
	}
	_, err = http.DefaultClient.Get("http://example.invalid/")
	if !errors.Is(err, ErrDisabled) {
		t.Fatalf("offline GET by name = %v, want ErrDisabled (no DNS lookup)", err)
	}
}

func TestGuardTransportRefusesLoopbackProxyOffline(t *testing.T) {
	offline(t)
	proxied := false
	proxySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { proxied = true }))
	defer proxySrv.Close()
	proxyURL, _ := url.Parse(proxySrv.URL)
	tr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	GuardTransport(tr)
	_, err := (&http.Client{Transport: tr}).Get("http://192.0.2.1/")
	if !errors.Is(err, ErrDisabled) || proxied {
		t.Fatalf("offline GET through a loopback proxy = %v (proxied=%v), want ErrDisabled", err, proxied)
	}
}

func TestDefaultTransportAllowsLoopbackOffline(t *testing.T) {
	offline(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	defer srv.Close()
	resp, err := http.DefaultClient.Get(srv.URL)
	if err != nil {
		t.Fatalf("loopback GET offline: %v", err)
	}
	_ = resp.Body.Close()
}
