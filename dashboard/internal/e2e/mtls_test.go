package e2e

import (
	"net/url"
	"testing"

	"github.com/PatrickH298/ip-valet/dashboard/internal/config"
	"github.com/PatrickH298/ip-valet/dashboard/internal/tlsclient"
	"github.com/PatrickH298/ip-valet/dashboard/internal/tlsclient/tlsclienttest"
)

// The dashboard reaches the admin API through an ingress that requires a
// client certificate; without one, the ingress turns it away.
func TestThroughMutualTLSProxy(t *testing.T) {
	t.Parallel()
	if env.skip != "" {
		t.Skip(env.skip)
	}
	serverCA, clientCA := tlsclienttest.NewCA(t, "ingress CA"), tlsclienttest.NewCA(t, "clients CA")
	proxy, _ := url.Parse(tlsclienttest.Proxy(t, env.apiAdmin, serverCA, clientCA))
	certPEM, keyPEM := clientCA.Issue(t, "dashboard", false)

	d := newDash(t, func(c *config.Config) {
		c.APIURL = proxy
		c.APITLS = tlsclient.Config{Cert: tlsclient.Source{PEM: certPEM}, Key: tlsclient.Source{PEM: keyPEM},
			CA: tlsclient.Source{PEM: serverCA.PEM}}
	})
	d.signIn("alice", alicePW)
	d.get("/realms").must(t, 200, "Realms")
	d.post("/realms", url.Values{"name": {"mtls"}}).must(t, 200, "mtls")

	d = newDash(t, func(c *config.Config) {
		c.APIURL = proxy
		c.APITLS = tlsclient.Config{CA: tlsclient.Source{PEM: serverCA.PEM}}
	})
	d.signIn("alice", alicePW)
	d.get("/realms").must(t, 502, "API server unreachable")
}
