package config

import (
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/PatrickH298/ip-valet/clients/sso-web/internal/httpx"
)

const key = "ipv_aaaaaaaaaaaaaaaa_bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"

func load(t *testing.T, env map[string]string, files map[string]string) (Config, error) {
	t.Helper()
	get := func(k string) (string, bool) { v, ok := env[k]; return v, ok }
	read := func(p string) ([]byte, error) {
		if v, ok := files[p]; ok {
			return []byte(v), nil
		}
		return nil, os.ErrNotExist
	}
	environ := func() []string {
		var out []string
		for k, v := range env {
			out = append(out, k+"="+v)
		}
		return out
	}
	return Load(get, read, environ)
}

func base() map[string]string {
	return map[string]string{
		"IPVALET_SSO_PUBLIC_URL":     "https://ip.example.com/",
		"IPVALET_SSO_API_URL":        "http://api:8080",
		"IPVALET_SSO_API_KEY":        key,
		"IPVALET_SSO_PROVIDER":       "oidc",
		"IPVALET_SSO_OIDC_ISSUER":    "https://idp.example.com/application/o/ip/",
		"IPVALET_SSO_OIDC_CLIENT_ID": "ip-valet",
		"IPVALET_SSO_RULE_STAFF":     "group=staff realm=office max_ttl=12h",
	}
}

func TestDefaults(t *testing.T) {
	c, err := load(t, base(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if c.ListenAddr != ":8091" || c.DetectListenAddr != "" || c.PublicURL.String() != "https://ip.example.com" || c.Title != "ip-valet" {
		t.Fatalf("%+v", c)
	}
	if c.OIDC.Issuer != "https://idp.example.com/application/o/ip/" || c.OIDC.ClientSecret != "" ||
		strings.Join(c.OIDC.Scopes, " ") != "openid profile email groups" || c.OIDC.UsernameClaim != "preferred_username" ||
		c.OIDC.GroupsClaim != "groups" {
		t.Fatalf("%+v", c.OIDC)
	}
	if c.DefaultSubnetV4 != 32 || c.DefaultSubnetV6 != 64 || c.MaxSubnetV4 != 24 || c.MaxSubnetV6 != 48 {
		t.Fatalf("subnets %+v", c)
	}
	if !c.TrustAll || len(c.TrustedProxies) != 2 || c.Cookies != httpx.CookiesAuto || len(c.Rules) != 1 || c.Rules[0].Name != "STAFF" {
		t.Fatalf("%+v", c)
	}
}

func TestSAMLAndDetection(t *testing.T) {
	env := base()
	env["IPVALET_SSO_PROVIDER"] = "saml"
	env["IPVALET_SSO_SAML_IDP_METADATA_FILE"] = "/md.xml"
	env["IPVALET_SSO_DETECT_V4_URL"] = "https://v4.ip.example.com/detect"
	env["IPVALET_SSO_DETECT_V6_URL"] = "https://v6.ip.example.com"
	env["IPVALET_SSO_DETECT_LISTEN_ADDR"] = ":8092"
	env["IPVALET_SSO_TRUSTED_PROXIES"] = "10.0.0.0/8, 192.0.2.1"
	c, err := load(t, env, map[string]string{"/md.xml": "<EntityDescriptor/>\n"})
	if err != nil {
		t.Fatal(err)
	}
	if string(c.SAML.Metadata) != "<EntityDescriptor/>" || c.SAML.EntityID != "https://ip.example.com/saml/metadata" ||
		c.SAML.GroupsAttribute != "groups" || c.SAML.UsernameAttribute != "" {
		t.Fatalf("%+v", c.SAML)
	}
	if c.DetectV4URL.String() != "https://v4.ip.example.com/detect" || c.DetectV6URL.String() != "https://v6.ip.example.com" ||
		c.DetectListenAddr != ":8092" || c.TrustAll || len(c.TrustedProxies) != 2 {
		t.Fatalf("%+v", c)
	}
}

func TestMessage(t *testing.T) {
	c, err := load(t, base(), nil)
	if err != nil || c.Message != "" {
		t.Fatalf("%q %v", c.Message, err)
	}
	env := base()
	env["IPVALET_SSO_MESSAGE"] = "  Welcome to ip-valet  "
	if c, err = load(t, env, nil); err != nil || c.Message != "Welcome to ip-valet" {
		t.Fatalf("%q %v", c.Message, err)
	}
	env = base()
	env["IPVALET_SSO_MESSAGE_FILE"] = "/message.txt"
	if c, err = load(t, env, map[string]string{"/message.txt": "Welcome.\r\nThen go to https://intranet.example.com\n"}); err != nil ||
		c.Message != "Welcome.\nThen go to https://intranet.example.com" {
		t.Fatalf("%q %v", c.Message, err)
	}
	env = base()
	env["IPVALET_SSO_MESSAGE"] = strings.Repeat("é", MaxMessage+1)
	if _, err = load(t, env, nil); err == nil || !strings.Contains(err.Error(), "at most 4000 characters") {
		t.Fatal(err)
	}
}

// The logout URL is kept as written: authentik's end-session URL answers
// 404 without its trailing slash.
func TestLogoutURL(t *testing.T) {
	env := base()
	env["IPVALET_SSO_LOGOUT_URL"] = " https://auth.example.com/application/o/ip-valet/end-session/ "
	c, err := load(t, env, nil)
	if err != nil || c.LogoutURL.String() != "https://auth.example.com/application/o/ip-valet/end-session/" {
		t.Fatalf("%v %v", c.LogoutURL, err)
	}
	env["IPVALET_SSO_LOGOUT_URL"] = "/end-session/"
	if _, err := load(t, env, nil); err == nil || !strings.Contains(err.Error(), "IPVALET_SSO_LOGOUT_URL") {
		t.Fatal(err)
	}
}

// The Continue button is optional; its URL may have a path, query and
// fragment, and its label defaults to Continue.
func TestContinue(t *testing.T) {
	env := base()
	if c, err := load(t, env, nil); err != nil || c.ContinueURL != nil || c.ContinueLabel != "" {
		t.Fatalf("by default: %v %q %v", c.ContinueURL, c.ContinueLabel, err)
	}
	env["IPVALET_SSO_CONTINUE_URL"] = " https://dash.example.com/d/home?org=1#top "
	c, err := load(t, env, nil)
	if err != nil || c.ContinueURL.String() != "https://dash.example.com/d/home?org=1#top" || c.ContinueLabel != "Continue" {
		t.Fatalf("%v %q %v", c.ContinueURL, c.ContinueLabel, err)
	}
	env["IPVALET_SSO_CONTINUE_LABEL"] = "  Open the\tdashboard "
	if c, err := load(t, env, nil); err != nil || c.ContinueLabel != "Open the dashboard" {
		t.Fatalf("%q %v", c.ContinueLabel, err)
	}
	for set, want := range map[[2]string]string{
		{"javascript:alert(1)", ""}:                           "IPVALET_SSO_CONTINUE_URL: must be an http or https URL",
		{"dash.example.com", ""}:                              "IPVALET_SSO_CONTINUE_URL: must be an http or https URL",
		{"https:///home", ""}:                                 "IPVALET_SSO_CONTINUE_URL: must name a host",
		{"https://me:pw@dash.example.com", ""}:                "IPVALET_SSO_CONTINUE_URL: must not carry credentials",
		{"", "Open the dashboard"}:                            "IPVALET_SSO_CONTINUE_LABEL: is set, but IPVALET_SSO_CONTINUE_URL",
		{"https://dash.example.com", strings.Repeat("x", 41)}: "IPVALET_SSO_CONTINUE_LABEL: must be at most 40 characters",
		{"https://dash.example.com", "Open\x07"}:              "IPVALET_SSO_CONTINUE_LABEL: must be plain text",
	} {
		env := base()
		env["IPVALET_SSO_CONTINUE_URL"], env["IPVALET_SSO_CONTINUE_LABEL"] = set[0], set[1]
		if _, err := load(t, env, nil); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", set, err, want)
		}
	}
}

func TestErrors(t *testing.T) {
	cases := []struct {
		set  map[string]string
		want string
	}{
		{map[string]string{"IPVALET_SSO_PUBLIC_URL": ""}, "IPVALET_SSO_PUBLIC_URL: required"},
		{map[string]string{"IPVALET_SSO_PUBLIC_URL": "https://ip.example.com/sub"}, "must not have a path"},
		{map[string]string{"IPVALET_SSO_API_KEY": "nope"}, "must be an ip-valet key"},
		{map[string]string{"IPVALET_SSO_PROVIDER": "ldap"}, "must be oidc or saml"},
		{map[string]string{"IPVALET_SSO_OIDC_SCOPES": "profile"}, "must include openid"},
		{map[string]string{"IPVALET_SSO_RULE_STAFF": "group=staff realm=office"}, "IPVALET_SSO_RULE_STAFF: max_ttl is required"},
		{map[string]string{"IPVALET_SSO_DETECT_V4_URL": "http://v4.ip.example.com"}, "must be https"},
		{map[string]string{"IPVALET_SSO_DETECT_V6_URL": "https://ip.example.com/detect"}, "a host other than"},
		{map[string]string{"IPVALET_SSO_DEFAULT_SUBNET_V4": "16"}, "wider than IPVALET_SSO_MAX_SUBNET_V4"},
		{map[string]string{"IPVALET_SSO_MAX_SUBNET_V6": "129"}, "between 0 and 128"},
		{map[string]string{"IPVALET_SSO_TRUSTED_PROXIES": "proxy"}, "not an IP address"},
		{map[string]string{"IPVALET_SSO_SESSION_IDLE": "13h"}, "must not be longer"},
		{map[string]string{"IPVALET_SSO_PROVIDER": "saml"}, "IPVALET_SSO_SAML_IDP_METADATA_URL: required"},
	}
	for _, tc := range cases {
		env := base()
		for k, v := range tc.set {
			env[k] = v
		}
		_, err := load(t, env, nil)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%v: got %v, want %q", tc.set, err, tc.want)
		}
	}
	// No rules at all.
	env := base()
	delete(env, "IPVALET_SSO_RULE_STAFF")
	if _, err := load(t, env, nil); err == nil || !strings.Contains(err.Error(), "at least one rule") {
		t.Fatal(err)
	}
	// Every problem is reported at once.
	env = base()
	env["IPVALET_SSO_API_URL"] = "ftp://x"
	env["IPVALET_SSO_LOG_LEVEL"] = "loud"
	_, err := load(t, env, nil)
	if n := len(strings.Split(err.Error(), "\n")); n != 2 || !errors.Is(err, err) {
		t.Fatalf("%d errors: %v", n, err)
	}
}

func TestRulesFile(t *testing.T) {
	const path = "/config/rules.conf"
	file := "# Office rules\n" +
		"admins group=admins realm=office max_ttl=24h\n" +
		"       manual=yes\n" +
		"vpn group=\"VPN users\" realm=vpn max_ttl=30d ttl=7d  # VPN\n"
	env := base() // IPVALET_SSO_RULE_STAFF
	env["IPVALET_SSO_RULES_FILE"] = path
	c, err := load(t, env, map[string]string{path: file})
	if err != nil {
		t.Fatal(err)
	}
	if c.RulesFile != path || len(c.Rules) != 3 {
		t.Fatalf("%q %+v", c.RulesFile, c.Rules)
	}
	// Variables and the file together, sorted by name whatever the case.
	for i, want := range []struct{ name, source string }{
		{"admins", path + " line 2"}, {"STAFF", "IPVALET_SSO_RULE_STAFF"}, {"vpn", path + " line 4"},
	} {
		if r := c.Rules[i]; r.Name != want.name || r.Source != want.source {
			t.Errorf("rule %d: %s from %s, want %s from %s", i, r.Name, r.Source, want.name, want.source)
		}
	}
	if !c.Rules[0].Manual || c.Rules[2].Group != "VPN users" || c.Rules[0].Label() != "admins ("+path+" line 2)" ||
		c.Rules[1].Label() != "STAFF" {
		t.Fatalf("%+v", c.Rules)
	}

	// The file alone is enough.
	delete(env, "IPVALET_SSO_RULE_STAFF")
	if c, err := load(t, env, map[string]string{path: file}); err != nil || len(c.Rules) != 2 {
		t.Fatal(c.Rules, err)
	}

	for name, tc := range map[string]struct {
		file, want string
		withVar    bool
	}{
		"syntax":     {file: "  realm=office", want: "IPVALET_SSO_RULES_FILE: " + path + ": line 1: an indented line"},
		"rule":       {file: "\nguests group=guests realm=office", want: "IPVALET_SSO_RULES_FILE: " + path + " line 2 (rule guests): max_ttl is required"},
		"same name":  {file: "staff group=x realm=office max_ttl=1h", withVar: true, want: "(rule staff): has the same name as the rule in IPVALET_SSO_RULE_STAFF"},
		"no rules":   {file: "# nothing yet\n", want: "at least one rule is required, in a variable or in IPVALET_SSO_RULES_FILE"},
		"unreadable": {want: "IPVALET_SSO_RULES_FILE: file does not exist"},
	} {
		env := base()
		delete(env, "IPVALET_SSO_RULE_STAFF")
		if tc.withVar {
			env["IPVALET_SSO_RULE_STAFF"] = "group=staff realm=office max_ttl=12h"
		}
		env["IPVALET_SSO_RULES_FILE"] = path
		files := map[string]string{path: tc.file}
		if name == "unreadable" {
			files = nil
		}
		_, err := load(t, env, files)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", name, err, tc.want)
		}
		if name == "unreadable" && strings.Contains(err.Error(), "at least one rule") {
			t.Errorf("unreadable: also blamed the missing rules: %v", err)
		}
	}
}

// The example rules file in deploy/ stays valid.
func TestExampleRulesFile(t *testing.T) {
	data, err := os.ReadFile("../../../../deploy/sso-web-rules.example.conf")
	if err != nil {
		t.Fatal(err)
	}
	env := base()
	delete(env, "IPVALET_SSO_RULE_STAFF")
	env["IPVALET_SSO_RULES_FILE"] = "/config/rules.conf"
	c, err := load(t, env, map[string]string{"/config/rules.conf": string(data)})
	if err != nil || len(c.Rules) != 4 {
		t.Fatal(c.Rules, err)
	}
}
