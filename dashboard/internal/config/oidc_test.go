package config

import (
	"slices"
	"strings"
	"testing"
)

func oidcEnv() map[string]string {
	env := base()
	env["IPVALET_DASHBOARD_PUBLIC_URL"] = "https://ipvalet.example.com/"
	env["IPVALET_DASHBOARD_OIDC_ISSUER"] = "https://auth.example.com/application/o/ip-valet-dashboard/"
	env["IPVALET_DASHBOARD_OIDC_CLIENT_ID"] = "dashboard"
	env["IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS"] = "Network Admins, ops"
	return env
}

func TestOIDCOffByDefault(t *testing.T) {
	c, err := load(base(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDC.Enabled() || c.PublicURL != nil || len(c.Warnings) != 0 {
		t.Fatalf("%+v", c)
	}
}

func TestOIDCDefaults(t *testing.T) {
	c, err := load(oidcEnv(), nil)
	if err != nil {
		t.Fatal(err)
	}
	o := c.OIDC
	if !o.Enabled() || c.PublicURL.String() != "https://ipvalet.example.com" ||
		o.Issuer != "https://auth.example.com/application/o/ip-valet-dashboard/" || o.ClientID != "dashboard" ||
		o.ClientSecret != "" || !slices.Equal(o.Scopes, []string{"openid", "profile", "email"}) ||
		o.UsernameClaim != "preferred_username" || o.GroupsClaim != "groups" || o.AllowedUsers != nil ||
		!slices.Equal(o.AllowedGroups, []string{"Network Admins", "ops"}) || o.LogoutURL != nil {
		t.Fatalf("%+v", o)
	}
}

func TestOIDCSettings(t *testing.T) {
	env := oidcEnv()
	delete(env, "IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS")
	env["IPVALET_DASHBOARD_OIDC_CLIENT_SECRET_FILE"] = "/run/secrets/oidc"
	env["IPVALET_DASHBOARD_OIDC_SCOPES"] = "openid,profile groups"
	env["IPVALET_DASHBOARD_OIDC_USERNAME_CLAIM"] = "email"
	env["IPVALET_DASHBOARD_OIDC_GROUPS_CLAIM"] = "realm_access.roles"
	env["IPVALET_DASHBOARD_OIDC_ALLOWED_USERS"] = " carol@example.com,,dave@example.com, carol@example.com "
	env["IPVALET_DASHBOARD_OIDC_LOGOUT_URL"] = "https://auth.example.com/application/o/ip-valet-dashboard/end-session/"
	c, err := load(env, map[string]string{"/run/secrets/oidc": "s3cret\n"})
	if err != nil {
		t.Fatal(err)
	}
	o := c.OIDC
	if o.ClientSecret != "s3cret" || !slices.Equal(o.Scopes, []string{"openid", "profile", "groups"}) ||
		o.UsernameClaim != "email" || o.GroupsClaim != "realm_access.roles" ||
		!slices.Equal(o.AllowedUsers, []string{"carol@example.com", "dave@example.com"}) || o.AllowedGroups != nil ||
		o.LogoutURL.String() != "https://auth.example.com/application/o/ip-valet-dashboard/end-session/" {
		t.Fatalf("%+v", o)
	}
}

func TestOIDCInvalid(t *testing.T) {
	for name, tc := range map[string]struct {
		set  map[string]string
		drop []string
		want string
	}{
		"no public URL":     {drop: []string{"IPVALET_DASHBOARD_PUBLIC_URL"}, want: "IPVALET_DASHBOARD_PUBLIC_URL: required with OpenID Connect"},
		"public URL path":   {set: map[string]string{"IPVALET_DASHBOARD_PUBLIC_URL": "https://example.com/dash"}, want: "must not have a path"},
		"public URL scheme": {set: map[string]string{"IPVALET_DASHBOARD_PUBLIC_URL": "ipvalet.example.com"}, want: "http or https"},
		"issuer":            {set: map[string]string{"IPVALET_DASHBOARD_OIDC_ISSUER": "auth.example.com"}, want: "IPVALET_DASHBOARD_OIDC_ISSUER: must be an http or https URL"},
		"no client id":      {drop: []string{"IPVALET_DASHBOARD_OIDC_CLIENT_ID"}, want: "IPVALET_DASHBOARD_OIDC_CLIENT_ID: required"},
		"no openid scope":   {set: map[string]string{"IPVALET_DASHBOARD_OIDC_SCOPES": "profile email"}, want: "must include openid"},
		"empty claim":       {set: map[string]string{"IPVALET_DASHBOARD_OIDC_GROUPS_CLAIM": " "}, want: "IPVALET_DASHBOARD_OIDC_GROUPS_CLAIM: must not be empty"},
		"nobody allowed": {set: map[string]string{"IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS": " , "},
			want: "IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS: set it, IPVALET_DASHBOARD_OIDC_ALLOWED_USERS or both"},
		"bad user":   {set: map[string]string{"IPVALET_DASHBOARD_OIDC_ALLOWED_USERS": "a:b"}, want: "must not contain a colon"},
		"logout URL": {set: map[string]string{"IPVALET_DASHBOARD_OIDC_LOGOUT_URL": "/end-session"}, want: "IPVALET_DASHBOARD_OIDC_LOGOUT_URL"},
	} {
		t.Run(name, func(t *testing.T) {
			env := oidcEnv()
			for k, v := range tc.set {
				env[k] = v
			}
			for _, k := range tc.drop {
				delete(env, k)
			}
			_, err := load(env, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("error %v, want %q", err, tc.want)
			}
		})
	}
}

// Unsetting the issuer alone brings back the local login: the other
// settings are ignored with a warning, not refused.
func TestOIDCWithoutIssuer(t *testing.T) {
	env := oidcEnv()
	delete(env, "IPVALET_DASHBOARD_OIDC_ISSUER")
	env["IPVALET_DASHBOARD_OIDC_SCOPES"] = "" // empty settings are not worth a warning
	c, err := load(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.OIDC.Enabled() || len(c.Warnings) != 1 ||
		!strings.Contains(c.Warnings[0], "IPVALET_DASHBOARD_OIDC_CLIENT_ID, IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS ignored") ||
		strings.Contains(c.Warnings[0], "SCOPES") {
		t.Fatalf("%+v %q", c.OIDC, c.Warnings)
	}
}
