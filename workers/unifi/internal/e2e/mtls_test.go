package e2e

import (
	"context"
	"encoding/hex"
	"io"
	"log/slog"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PatrickH298/ip-valet/workers/unifi/internal/app"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/config"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/rules"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/tlsclient"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/tlsclient/tlsclienttest"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/unifi/unifitest"
)

// The worker reaches the API through an ingress that requires a client
// certificate: desired state, status reports and the change-signal stream
// all pass through it. Without a certificate, the ingress turns it away.
func TestThroughMutualTLSProxy(t *testing.T) {
	if env.skip != "" {
		t.Skip(env.skip)
	}
	realm := "tls" + hex.EncodeToString([]byte{byte(time.Now().UnixNano())})
	admin(t, 201, "POST", "/v1/admin/realms", map[string]any{"name": realm})
	cid := admin(t, 201, "POST", "/v1/admin/clients", map[string]any{"name": "web " + realm, "realms": []string{realm}})["id"].(string)
	ckey := admin(t, 201, "POST", "/v1/admin/keys", map[string]any{"kind": "client", "client_id": cid, "name": "c"})["key"].(string)
	wid := admin(t, 201, "POST", "/v1/admin/workers", map[string]any{"name": "unifi " + realm, "label": "UniFi",
		"ipv4": true, "ipv6": true})["id"].(string)
	admin(t, 201, "POST", "/v1/admin/workers/"+wid+"/subscriptions", map[string]any{"realm": realm, "user": "*", "group": "*"})
	wkey := admin(t, 201, "POST", "/v1/admin/keys", map[string]any{"kind": "worker", "worker_id": wid, "name": "w"})["key"].(string)

	serverCA, clientCA := tlsclienttest.NewCA(t, "ingress CA"), tlsclienttest.NewCA(t, "clients CA")
	proxy, _ := url.Parse(tlsclienttest.Proxy(t, env.apiPublic, serverCA, clientCA))
	certPEM, keyPEM := clientCA.Issue(t, "unifi", false)
	ctl := unifitest.New("unifi-key")
	defer ctl.Close()
	ctlURL, _ := url.Parse(ctl.URL)
	rule, err := rules.Parse("ALL", "realm="+realm+" ipv4_list=tls-v4 ipv6_list=tls-v6")
	if err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{APIURL: proxy, APIKey: wkey, ControllerURL: ctlURL, ControllerKey: "unifi-key", Site: "Default",
		VerifyTLS: true, Rules: []rules.Rule{rule}, CreateLists: true, Floor: rules.Floor{MinV4: 24, MinV6: 48},
		SyncInterval: time.Hour, Timeout: 5 * time.Second, DataDir: t.TempDir(), Instance: "mtls",
		APITLS: tlsclient.Config{Cert: tlsclient.Source{PEM: certPEM}, Key: tlsclient.Source{PEM: keyPEM},
			CA: tlsclient.Source{PEM: serverCA.PEM}}}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	// Without the client certificate: refused at the ingress.
	bare := cfg
	bare.APITLS = tlsclient.Config{CA: tlsclient.Source{PEM: serverCA.PEM}}
	w, err := app.New(bare, log)
	if err != nil {
		t.Fatal(err)
	}
	if res := w.Sync(context.Background()); res.Err == nil || res.Reported {
		t.Fatalf("synced without a client certificate: %+v", res)
	}

	w, err = app.New(cfg, log)
	if err != nil {
		t.Fatal(err)
	}
	submit(t, ckey, realm, "ann", "staff", "8.8.8.8")
	if res := w.Sync(context.Background()); res.Err != nil || !res.Reported {
		t.Fatalf("sync: %+v", res)
	}
	if got := strings.Join(ctl.Items("tls-v4"), " "); got != "8.8.8.8/32" {
		t.Fatalf("tls-v4 = %q", got)
	}
	// Running: the change signal, streamed through the ingress, brings a
	// new entry in long before the hour-long sync interval.
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _ = w.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	submit(t, ckey, realm, "bob", "staff", "8.8.4.4")
	waitFor(t, "8.8.4.4 in tls-v4", func() bool { return strings.Join(ctl.Items("tls-v4"), " ") == "8.8.4.4/32 8.8.8.8/32" })
}
