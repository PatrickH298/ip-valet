package config

import (
	"bytes"
	"strings"
	"testing"

	"github.com/PatrickH298/ip-valet/dashboard/internal/tlsclient/tlsclienttest"
)

func TestAPIMutualTLS(t *testing.T) {
	ca := tlsclienttest.NewCA(t, "clients")
	certPEM, keyPEM := ca.Issue(t, "client", false)
	files := map[string]string{"/certs/client.crt": string(certPEM), "/certs/ca.crt": string(ca.PEM)}
	env := base()
	env["IPVALET_DASHBOARD_API_URL"] = "https://api.example.com"
	env["IPVALET_DASHBOARD_API_CLIENT_CERT_FILE"] = "/certs/client.crt"
	// Inline, on one line with \n escapes, as an .env file might hold it.
	env["IPVALET_DASHBOARD_API_CLIENT_KEY"] = strings.ReplaceAll(string(keyPEM), "\n", `\n`)
	env["IPVALET_DASHBOARD_API_CA_FILE"] = "/certs/ca.crt"
	c, err := load(env, files)
	if err != nil {
		t.Fatal(err)
	}
	if c.APITLS.Cert.Path != "/certs/client.crt" || c.APITLS.Key.Path != "" || !bytes.Equal(c.APITLS.Key.PEM, keyPEM) ||
		!c.APITLS.ClientCert() {
		t.Fatalf("%+v", c.APITLS)
	}
	if leaf, err := c.APITLS.Check(); err != nil || leaf.Subject.CommonName != "client" {
		t.Fatal(leaf, err)
	}
	// Unset by default.
	if c, err := load(base(), nil); err != nil || c.APITLS.Enabled() {
		t.Fatal(c.APITLS, err)
	}

	for _, tc := range []struct {
		set  map[string]string
		want string
	}{
		{map[string]string{"IPVALET_DASHBOARD_API_CLIENT_KEY": ""}, "IPVALET_DASHBOARD_API_CLIENT_CERT: set both the client certificate and its key"},
		{map[string]string{"IPVALET_DASHBOARD_API_URL": "http://api:8080"}, "IPVALET_DASHBOARD_API_URL: must be an https URL"},
		{map[string]string{"IPVALET_DASHBOARD_API_CA_FILE": "", "IPVALET_DASHBOARD_API_CA": "not PEM"}, "IPVALET_DASHBOARD_API_CA: CA: no PEM certificates found"},
		{map[string]string{"IPVALET_DASHBOARD_API_CLIENT_CERT": "x"}, "set either IPVALET_DASHBOARD_API_CLIENT_CERT or IPVALET_DASHBOARD_API_CLIENT_CERT_FILE"},
		{map[string]string{"IPVALET_DASHBOARD_API_CLIENT_CERT_FILE": "/missing.crt"}, "IPVALET_DASHBOARD_API_CLIENT_CERT_FILE: cannot read file"},
	} {
		e := base()
		for k, v := range env {
			e[k] = v
		}
		for k, v := range tc.set {
			if v == "" {
				delete(e, k)
				continue
			}
			e[k] = v
		}
		_, err := load(e, files)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: got %v, want %q", tc.set, err, tc.want)
		}
	}
}
