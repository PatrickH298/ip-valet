package tlsclient

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PatrickH298/ip-valet/clients/sso-web/internal/tlsclient/tlsclienttest"
)

// whoAmI answers with the client certificate's common name.
var whoAmI = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	_, _ = io.WriteString(w, r.TLS.PeerCertificates[0].Subject.CommonName)
})

func get(t *testing.T, conf *tls.Config, url string) (string, error) {
	t.Helper()
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = conf
	tr.DisableKeepAlives = true // a handshake per request, as after a reconnect
	resp, err := (&http.Client{Transport: tr, Timeout: 5 * time.Second}).Get(url)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return string(b), nil
}

func TestMutualTLS(t *testing.T) {
	serverCA, clientCA := tlsclienttest.NewCA(t, "server CA"), tlsclienttest.NewCA(t, "client CA")
	srv := tlsclienttest.Server(t, whoAmI, serverCA, clientCA)
	certPEM, keyPEM := clientCA.Issue(t, "dashboard", false)

	conf, err := Config{Cert: Source{PEM: certPEM}, Key: Source{PEM: keyPEM}, CA: Source{PEM: serverCA.PEM}}.TLS(nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := get(t, conf, srv.URL); err != nil || got != "dashboard" {
		t.Fatalf("%q %v", got, err)
	}
	// Without a client certificate the server refuses the connection.
	conf, _ = Config{CA: Source{PEM: serverCA.PEM}}.TLS(nil)
	if _, err := get(t, conf, srv.URL); err == nil {
		t.Fatal("accepted without a client certificate")
	}
	// A certificate from another CA is refused.
	oc, ok := tlsclienttest.NewCA(t, "other").Issue(t, "stranger", false)
	conf, _ = Config{Cert: Source{PEM: oc}, Key: Source{PEM: ok}, CA: Source{PEM: serverCA.PEM}}.TLS(nil)
	if _, err := get(t, conf, srv.URL); err == nil {
		t.Fatal("accepted a certificate from another CA")
	}
	// Without the server's CA, its certificate is not trusted.
	conf, _ = Config{Cert: Source{PEM: certPEM}, Key: Source{PEM: keyPEM}}.TLS(nil)
	if _, err := get(t, conf, srv.URL); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("trusted an unknown server CA: %v", err)
	}
}

func TestCheck(t *testing.T) {
	c := tlsclienttest.NewCA(t, "client CA")
	certPEM, keyPEM := c.Issue(t, "worker", false)
	_, otherKey := c.Issue(t, "other", false)
	if leaf, err := (Config{Cert: Source{PEM: certPEM}, Key: Source{PEM: keyPEM}}).Check(); err != nil ||
		leaf.Subject.CommonName != "worker" {
		t.Fatal(leaf, err)
	}
	if leaf, err := (Config{}).Check(); err != nil || leaf != nil {
		t.Fatal(leaf, err)
	}
	for name, cfg := range map[string]Config{
		"cert without key": {Cert: Source{PEM: certPEM}},
		"key without cert": {Key: Source{PEM: keyPEM}},
		"mismatched key":   {Cert: Source{PEM: certPEM}, Key: Source{PEM: otherKey}},
		"not PEM":          {Cert: Source{PEM: []byte("nope")}, Key: Source{PEM: keyPEM}},
		"CA not PEM":       {CA: Source{PEM: []byte("nope")}},
	} {
		if _, err := cfg.Check(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if _, err := cfg.TLS(nil); err == nil {
			t.Errorf("%s: TLS accepted", name)
		}
	}
	if conf, err := (Config{}).TLS(nil); conf != nil || err != nil {
		t.Fatal(conf, err)
	}
}

// A certificate renewed on disk is picked up at the next connection after
// the reload interval; a half-written renewal keeps the old one in use.
func TestReload(t *testing.T) {
	old := ReloadInterval
	ReloadInterval = 0
	t.Cleanup(func() { ReloadInterval = old })
	serverCA, clientCA := tlsclienttest.NewCA(t, "server CA"), tlsclienttest.NewCA(t, "client CA")
	srv := tlsclienttest.Server(t, whoAmI, serverCA, clientCA)
	dir := t.TempDir()
	certPath, keyPath := filepath.Join(dir, "client.crt"), filepath.Join(dir, "client.key")
	write := func(certPEM, keyPEM []byte, when time.Time) {
		t.Helper()
		for p, b := range map[string][]byte{certPath: certPEM, keyPath: keyPEM} {
			if b == nil {
				continue
			}
			if err := os.WriteFile(p, b, 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(p, when, when); err != nil {
				t.Fatal(err)
			}
		}
	}
	c1, k1 := clientCA.Issue(t, "first", false)
	write(c1, k1, time.Now().Add(-time.Hour))
	var mu sync.Mutex
	var reloads []string
	conf, err := Config{Cert: Source{Path: certPath, PEM: c1}, Key: Source{Path: keyPath, PEM: k1},
		CA: Source{PEM: serverCA.PEM}}.TLS(func(leaf *x509.Certificate, err error) {
		mu.Lock()
		defer mu.Unlock()
		if err != nil {
			reloads = append(reloads, "error")
			return
		}
		reloads = append(reloads, leaf.Subject.CommonName)
	})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := get(t, conf, srv.URL); err != nil || got != "first" {
		t.Fatalf("%q %v", got, err)
	}
	// Halfway through a renewal: a new certificate, the old key.
	c2, k2 := clientCA.Issue(t, "second", false)
	write(c2, nil, time.Now())
	if got, err := get(t, conf, srv.URL); err != nil || got != "first" {
		t.Fatalf("half-written renewal: %q %v", got, err)
	}
	write(nil, k2, time.Now().Add(time.Second))
	if got, err := get(t, conf, srv.URL); err != nil || got != "second" {
		t.Fatalf("after renewal: %q %v", got, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if strings.Join(reloads, ",") != "error,second" {
		t.Fatalf("reloads: %v", reloads)
	}
}
