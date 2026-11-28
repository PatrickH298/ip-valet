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

func TestHealthcheckCommand(t *testing.T) {
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte("in sync 3s ago\n"))
	}))
	defer healthy.Close()
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "not in sync since the start 9m0s ago: controller down", http.StatusServiceUnavailable)
	}))
	defer failing.Close()
	port := func(s *httptest.Server) string {
		_, p, _ := net.SplitHostPort(s.Listener.Addr().String())
		return p
	}

	for _, tc := range []struct {
		name string
		env  map[string]string
		code int
		out  string
	}{
		{"healthy", map[string]string{"IPVALET_UNIFI_HEALTH_ADDR": "127.0.0.1:" + port(healthy)}, 0, ""},
		{"wildcard address", map[string]string{"IPVALET_UNIFI_HEALTH_ADDR": ":" + port(healthy)}, 0, ""},
		{"failing", map[string]string{"IPVALET_UNIFI_HEALTH_ADDR": "127.0.0.1:" + port(failing)}, 1, "controller down"},
		{"turned off", map[string]string{"IPVALET_UNIFI_HEALTH_ADDR": ""}, 0, "no health endpoint"},
	} {
		var out bytes.Buffer
		env := Env{Stdout: &out, Stderr: &out, Getenv: func(k string) (string, bool) { v, ok := tc.env[k]; return v, ok }}
		if code := Main(context.Background(), []string{"healthcheck"}, env); code != tc.code ||
			!strings.Contains(out.String(), tc.out) {
			t.Errorf("%s: exit %d, %q", tc.name, code, out.String())
		}
	}
}
