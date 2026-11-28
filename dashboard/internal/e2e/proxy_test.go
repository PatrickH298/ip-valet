package e2e

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/PatrickH298/ip-valet/dashboard/internal/app"
	"github.com/PatrickH298/ip-valet/dashboard/internal/config"
)

// A reverse proxy in front of the API server that refuses /v1/admin/ to the
// dashboard is named as the culprit, on a page and at start, rather than
// blamed on the key.
func TestProxyRefusesAdminAPI(t *testing.T) {
	t.Parallel()
	if env.skip != "" {
		t.Skip(env.skip)
	}
	target, _ := url.Parse(env.api)
	rp := httputil.NewSingleHostReverseProxy(target)
	var refuse atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() && strings.HasPrefix(r.URL.Path, "/v1/admin/") {
			http.Error(w, "403 Forbidden", http.StatusForbidden)
			return
		}
		rp.ServeHTTP(w, r)
	}))
	t.Cleanup(proxy.Close)
	proxyURL, _ := url.Parse(proxy.URL)

	d := newDash(t, func(c *config.Config) { c.APIURL = proxyURL })
	d.signIn("alice", alicePW)
	d.get("/realms").must(t, 200, "Realms")
	refuse.Store(true)
	d.get("/realms").must(t, 502, "Admin API refused", "answered 403", "must let the dashboard reach /v1/admin/")

	key := admin(t, 201, "POST", "/v1/admin/keys", map[string]any{"kind": "admin", "name": "behind a proxy"})["key"].(string)
	cfg := testConfig(t, key)
	cfg.APIURL = proxyURL
	if _, err := app.Start(context.Background(), cfg, logger()); err == nil ||
		!strings.Contains(err.Error(), "must let the dashboard reach /v1/admin/") {
		t.Fatalf("start behind a refusing proxy: %v", err)
	}
}
