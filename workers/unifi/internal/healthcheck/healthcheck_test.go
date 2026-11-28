package healthcheck

import (
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestURL(t *testing.T) {
	for addr, want := range map[string]string{
		":8080":          "http://127.0.0.1:8080/healthz",
		"0.0.0.0:8090":   "http://127.0.0.1:8090/healthz",
		"[::]:8091":      "http://[::1]:8091/healthz",
		"127.0.0.1:8093": "http://127.0.0.1:8093/healthz",
		"10.0.0.5:8080":  "http://10.0.0.5:8080/healthz",
	} {
		if got, err := URL(addr, "/healthz"); err != nil || got != want {
			t.Errorf("%s: %s %v, want %s", addr, got, err, want)
		}
	}
	if _, err := URL("8080", "/healthz"); err == nil {
		t.Fatal("an address without a port accepted")
	}
}

func TestCheck(t *testing.T) {
	var healthy atomic.Bool
	healthy.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/readyz" || !healthy.Load() {
			http.Error(w, "database unavailable", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	}))
	defer srv.Close()
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	if err := Check(":"+port, "/readyz"); err != nil {
		t.Fatal(err)
	}
	healthy.Store(false)
	if err := Check(":"+port, "/readyz"); err == nil || !strings.Contains(err.Error(), "503 database unavailable") {
		t.Fatal(err)
	}
	srv.Close()
	if err := Check(":"+port, "/readyz"); err == nil {
		t.Fatal("a closed port passed")
	}
}
