package app

import (
	"bytes"
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// The healthcheck command asks /healthz on the listen address, reading nothing
// but IPVALET_DASHBOARD_LISTEN_ADDR.
func TestHealthcheckCommand(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	}))
	defer up.Close()
	_, port, _ := net.SplitHostPort(up.Listener.Addr().String())
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not ready", http.StatusServiceUnavailable)
	}))
	defer down.Close()
	_, downPort, _ := net.SplitHostPort(down.Listener.Addr().String())

	for addr, want := range map[string]int{":" + port: 0, "127.0.0.1:" + port: 0, ":" + downPort: 1} {
		var out, errOut bytes.Buffer
		code := Main(context.Background(), []string{"healthcheck"}, Env{Stdout: &out, Stderr: &errOut, Getenv: func(k string) (string, bool) {
			if k == "IPVALET_DASHBOARD_LISTEN_ADDR" {
				return addr, true
			}
			return "", false
		}})
		if code != want {
			t.Errorf("%s: exit %d, want %d: %s", addr, code, want, errOut.String())
		}
		if want == 1 && !strings.Contains(errOut.String(), "503 not ready") {
			t.Errorf("%s: %q", addr, errOut.String())
		}
	}
}
