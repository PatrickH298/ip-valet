package e2e

import (
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PatrickH298/ip-valet/dashboard/internal/auth"
	"github.com/PatrickH298/ip-valet/dashboard/internal/config"
	"github.com/PatrickH298/ip-valet/dashboard/internal/oidctest"
)

// TestOIDC signs in with OpenID Connect, which replaces the local login:
// only allowed groups get in, and their changes are audited under the
// provider's user name.
func TestOIDC(t *testing.T) {
	t.Parallel()
	idp := oidctest.New(t)
	logout := idp.EndSessionURL()
	d := newDash(t, func(c *config.Config) {
		// The local login is not used, so its data directory need not exist.
		c.DataDir = filepath.Join(t.TempDir(), "missing")
		c.OIDC = auth.OIDCConfig{Issuer: idp.URL, ClientID: idp.ClientID, ClientSecret: idp.Secret,
			Scopes: []string{"openid", "profile", "email"}, UsernameClaim: "preferred_username", GroupsClaim: "groups",
			AllowedGroups: []string{"ipvalet-admins"}}
		c.OIDC.LogoutURL, _ = url.Parse(logout)
	})

	// Someone outside the allowed groups is turned away.
	idp.SignInAs("mallory", "users")
	d.get("/realms").must(t, 403, "You are signed in at", "as mallory, but this account may not use the dashboard",
		"sign out of")
	// The local login no longer works: a password post just leads to the
	// provider.
	d.post("/login", url.Values{"name": {"alice"}, "password": {alicePW}}).must(t, 403, "as mallory")

	idp.SignInAs("erin", "users", "ipvalet-admins")
	p := d.get("/realms").must(t, 200, "Realms", "erin", "Sign out")
	if p.URL.Path != "/realms" {
		t.Fatalf("after sign-in: %s", p.URL)
	}
	// No Account page: the provider owns the login.
	if strings.Contains(p.Body, `href="/account"`) {
		t.Fatal("a link to the Account page")
	}
	d.get("/account").must(t, 404)
	// The sign-out form may lead to the provider's sign-out page.
	if csp := p.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "form-action 'self' "+idp.URL+";") {
		t.Fatalf("CSP: %s", csp)
	}

	realm := uniq("r")
	d.post("/realms", url.Values{"name": {realm}}).must(t, 200, "Realm "+realm)
	audit := items(admin(t, 200, "GET", "/v1/admin/audit?action=realm.create&realm="+realm, nil))
	if len(audit) != 1 || audit[0]["on_behalf_of"] != "erin" || audit[0]["actor"] != d.KeyID {
		t.Fatalf("audit: %v", audit)
	}

	p = d.post("/logout", nil).must(t, 200, "signed out of the provider")
	if p.URL.String() != logout {
		t.Fatalf("after sign-out: %s", p.URL)
	}
	if p := d.get("/login"); p.Status != 200 || !strings.Contains(p.Body, "Sign in with") {
		t.Fatalf("sign-in page after sign-out: %d\n%s", p.Status, text(p.Body))
	}
}
