package e2e

import (
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PatrickH298/ip-valet/clients/sso-web/internal/tlsclient/tlsclienttest"
)

// Two rules: staff go to office (whose own TTL rule allows staff 1 day),
// vpn-users go to vpn for a week by one click, 30 days at most, and may
// enter addresses (vpn caps each user at 2 addresses).
func rulesEnv(extra map[string]string) map[string]string {
	m := map[string]string{
		"IPVALET_SSO_RULE_STAFF": "group=staff realm=office max_ttl=7d",
		"IPVALET_SSO_RULE_VPN":   "group=vpn-users realm=vpn max_ttl=30d ttl=7d manual=yes",
	}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func with(a, b map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		out[k] = v
	}
	return out
}

// detect asks the detection endpoint, as the page's script does, from addr.
func detect(t *testing.T, s site, token, addr string) map[string]string {
	t.Helper()
	req, _ := http.NewRequest("GET", s.detect+"?t="+url.QueryEscape(token), nil)
	req.Header.Set("Origin", s.base)
	req.Header.Set("X-Forwarded-For", addr)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if got := resp.Header.Get("Access-Control-Allow-Origin"); got != s.base {
		t.Fatalf("Access-Control-Allow-Origin %q, want %q", got, s.base)
	}
	var out map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&out)
	out["status"] = resp.Status
	return out
}

func TestRegisterAndRevoke(t *testing.T) {
	if env.skip != "" {
		t.Skip(env.skip)
	}
	idp := newFakeOIDC(t)
	s := startSite(t, with(idp.env(), rulesEnv(nil)))
	idp.signInAs("ann", "staff", "vpn-users", "unrelated")
	b := newBrowser(t, "8.8.8.8")

	// Visiting signs in through the IdP and lands on the page, which shows
	// the connection's address and asks the IPv6-only host for the other.
	home := b.get(s.base + "/")
	if home.status != 200 || !strings.HasPrefix(home.url, s.base) {
		t.Fatalf("%d %s", home.status, home.url)
	}
	mustContain(t, home, "Your addresses", "ann", "8.8.8.8", `data-detect-url="`+s.detect+`"`,
		"Registers them in office for 7 days and in vpn for 7 days.", "Enter an address", "You have no registered addresses",
		`<option value="30d">30 days</option>`, "Goes to vpn.")
	mustNotContain(t, home, "Where your addresses go")
	if strings.Contains(home.body, "data-continue") {
		t.Fatal("a Continue button the site does not have")
	}

	got := detect(t, s, detectToken(t, home), "2a00:1450:4001:80b::1234")
	if got["family"] != "ipv6" || got["address"] != "2a00:1450:4001:80b::1234" || got["proof"] == "" {
		t.Fatalf("detect: %v", got)
	}

	// One click registers both addresses in both realms. office's own TTL
	// rule allows staff only a day, so office is asked again for that.
	p := b.post(s.base+"/register", s.base, url.Values{"subnet_v4": {"32"}, "subnet_v6": {"64"}, "proof": {got["proof"]}})
	mustContain(t, p, "Registered", "8.8.8.8/32 in office, until", "(for 1 day, the longest office allows)",
		"8.8.8.8/32 in vpn, until", "2a00:1450:4001:80b::/64 in office", "2a00:1450:4001:80b::/64 in vpn")
	es := entries(t, "ann")
	if len(es) != 4 {
		t.Fatalf("%d entries: %v", len(es), es)
	}
	for _, e := range es {
		exp, _ := time.Parse(time.RFC3339, e["expires_at"].(string))
		left := time.Until(exp)
		want := 7 * 24 * time.Hour
		if e["realm"] == "office" {
			want = 24 * time.Hour
		}
		if left > want || left < want-time.Hour || e["group"] != map[string]string{"office": "staff", "vpn": "vpn-users"}[e["realm"].(string)] {
			t.Fatalf("entry %v: %s left", e, left)
		}
	}
	mustContain(t, p, "8.8.8.8/32", "2a00:1450:4001:80b::/64", "Revoke")

	// Manual entry: vpn caps ann at 2 addresses, which she has.
	p = b.post(s.base+"/register/manual", s.base, url.Values{"address": {"1.1.1.1"}, "ttl": {"30d"}})
	mustContain(t, p, "Nothing was registered", "1.1.1.1/32 in vpn: You already have the most addresses vpn allows (2). Revoke one below")
	// The site's own limits come first.
	p = b.post(s.base+"/register/manual", s.base, url.Values{"address": {"1.1.0.0/16"}, "ttl": {"1d"}})
	mustContain(t, p, "IPv4 subnets may be at most /24 here; /16 is wider.")
	p = b.post(s.base+"/register/manual", s.base, url.Values{"address": {"1.1.1.1"}, "ttl": {"90d"}})
	mustContain(t, p, "Choose how long to keep the address, up to 30 days.")
	p = b.post(s.base+"/register/manual", s.base, url.Values{"address": {"not an address"}, "ttl": {"1d"}})
	mustContain(t, p, "not an address is not an address.")

	// Revoking an address removes it everywhere, which frees a place.
	p = b.post(s.base+"/revoke", s.base, url.Values{"prefix": {"8.8.8.8/32"}})
	mustContain(t, p, "Revoked 8.8.8.8/32 from office and vpn.")
	mustNotContain(t, p, "8.8.8.8/32 office")
	p = b.post(s.base+"/register/manual", s.base, url.Values{"address": {"1.1.1.1"}, "ttl": {"3d"}})
	mustContain(t, p, "Registered", "1.1.1.1/32 in vpn, until")
	mustNotContain(t, p, "1.1.1.1/32 in office")
	p = b.post(s.base+"/revoke", s.base, url.Values{"prefix": {"8.8.8.8/32"}})
	mustContain(t, p, "Nothing was revoked", "8.8.8.8/32 is not registered for you.")

	// A subnet the site allows but the realms do not (/32 is their limit).
	p = b.post(s.base+"/register", s.base, url.Values{"subnet_v4": {"28"}})
	mustContain(t, p, "Nothing was registered", "8.8.8.0/28 in office: office accepts IPv4 subnets no wider than /32. Choose /32 or narrower.")

	// Signing out ends the session.
	p = b.post(s.base+"/logout", s.base, nil)
	mustContain(t, p, "Signed out")
}

func TestNoAccess(t *testing.T) {
	if env.skip != "" {
		t.Skip(env.skip)
	}
	idp := newFakeOIDC(t)
	s := startSite(t, with(idp.env(), rulesEnv(nil)))
	idp.signInAs("eve", "guests")
	b := newBrowser(t, "8.8.8.8")
	p := b.get(s.base + "/")
	if p.status != http.StatusForbidden {
		t.Fatalf("%d", p.status)
	}
	mustContain(t, p, "No access", "You are signed in as eve, but your account is not allowed to register addresses here.")
	// No session was made: posting is sent to sign in again, and refused again.
	p = b.post(s.base+"/register", s.base, url.Values{})
	if p.status != http.StatusForbidden {
		t.Fatalf("%d", p.status)
	}
}

func TestUserRuleAndUserinfoGroups(t *testing.T) {
	if env.skip != "" {
		t.Skip(env.skip)
	}
	idp := newFakeOIDC(t)
	idp.mu.Lock()
	idp.groupsInUserinfo = true
	idp.mu.Unlock()
	s := startSite(t, with(idp.env(), rulesEnv(map[string]string{
		"IPVALET_SSO_RULE_BOSS": "user=boss realm=office as=management max_ttl=unlimited ttl=12h",
		"IPVALET_SSO_MESSAGE":   "Welcome to <ip-valet>!\nOnce registered, go to https://intranet.example.com.",
	})))
	// Groups only in userinfo still count.
	idp.signInAs("carl", "vpn-users")
	b := newBrowser(t, "9.9.9.9")
	p := b.get(s.base + "/")
	mustContain(t, p, "Registers them in vpn for 7 days.", `<div class="card notice">Welcome to &lt;ip-valet&gt;!
Once registered, go to <a href="https://intranet.example.com" rel="noopener noreferrer">https://intranet.example.com</a>.</div>`)
	mustNotContain(t, p, "office")
	// A user rule needs no group; its entries carry the rule's group.
	idp.signInAs("boss")
	b = newBrowser(t, "9.9.9.10")
	p = b.get(s.base + "/")
	mustContain(t, p, "Registers them in office for 12 hours.")
	mustNotContain(t, p, "Enter an address")
	p = b.post(s.base+"/register", s.base, url.Values{})
	mustContain(t, p, "9.9.9.10/32 in office")
	if es := entries(t, "boss"); len(es) != 1 || es[0]["group"] != "management" {
		t.Fatalf("%v", es)
	}
}

func TestDetectionProofs(t *testing.T) {
	if env.skip != "" {
		t.Skip(env.skip)
	}
	idp := newFakeOIDC(t)
	s := startSite(t, with(idp.env(), rulesEnv(nil)))
	idp.signInAs("dora", "vpn-users")
	dora := newBrowser(t, "8.8.4.4")
	home := dora.get(s.base + "/")
	if got := detect(t, s, "forged", "2a00:1450:4001:80b::1"); got["status"] != "403 Forbidden" || got["proof"] != "" {
		t.Fatalf("forged token: %v", got)
	}
	// Someone else's proof is no use: it is tied to their session.
	idp.signInAs("finn", "vpn-users")
	finn := newBrowser(t, "8.8.4.5")
	finnsProof := detect(t, s, detectToken(t, finn.get(s.base+"/")), "2a00:1450:4001:80b::5")["proof"]
	p := dora.post(s.base+"/register", s.base, url.Values{"proof": {finnsProof, "garbage"}})
	mustContain(t, p, "8.8.4.4/32 in vpn", "An address detected earlier had expired and was left out.")
	mustNotContain(t, p, "2a00:1450:4001:80b::")
	// Dora's own proof works.
	proof := detect(t, s, detectToken(t, home), "2a00:1450:4001:80b::4")["proof"]
	p = dora.post(s.base+"/register", s.base, url.Values{"proof": {proof}})
	mustContain(t, p, "2a00:1450:4001:80b::/64 in vpn")
}

func TestCrossSiteAndUntrustedProxies(t *testing.T) {
	if env.skip != "" {
		t.Skip(env.skip)
	}
	idp := newFakeOIDC(t)
	s := startSite(t, with(idp.env(), rulesEnv(map[string]string{"IPVALET_SSO_TRUSTED_PROXIES": "none"})))
	idp.signInAs("gus", "vpn-users")
	b := newBrowser(t, "8.8.8.8")
	home := b.get(s.base + "/")
	// With no trusted proxy, X-Forwarded-For is ignored: the address is the
	// connection's own, which the realm's IP rules refuse.
	mustContain(t, home, "127.0.0.1")
	mustNotContain(t, home, "8.8.8.8")
	p := b.post(s.base+"/register", s.base, url.Values{})
	mustContain(t, p, "127.0.0.1/32 in vpn: vpn does not accept this address.")
	// A form posted from another site is refused.
	p = b.post(s.base+"/register", "https://evil.example", url.Values{})
	if p.status != http.StatusForbidden {
		t.Fatalf("%d", p.status)
	}
	mustContain(t, p, "Request refused")
}

// Two rules for one realm: the most permissive wins, once.
func TestSameRealmMostPermissive(t *testing.T) {
	if env.skip != "" {
		t.Skip(env.skip)
	}
	idp := newFakeOIDC(t)
	s := startSite(t, with(idp.env(), map[string]string{
		"IPVALET_SSO_RULE_USERS":  "group=users realm=office max_ttl=12h",
		"IPVALET_SSO_RULE_ADMINS": "group=admins realm=office max_ttl=24h manual=yes",
	}))
	idp.signInAs("patrick", "users", "admins")
	b := newBrowser(t, "8.8.8.9")
	p := b.get(s.base + "/")
	mustContain(t, p, "Registers them in office for 1 day.", "Enter an address", `<option value="1d" selected>1 day</option>`)
	mustNotContain(t, p, "Registers them in office for 12 hours")
	p = b.post(s.base+"/register", s.base, url.Values{})
	mustContain(t, p, "Registered", "8.8.8.9/32 in office, until")
	es := entries(t, "patrick")
	if len(es) != 1 || es[0]["group"] != "admins" {
		t.Fatalf("want one entry in admins: %v", es)
	}
	exp, _ := time.Parse(time.RFC3339, es[0]["expires_at"].(string))
	if left := time.Until(exp); left > 24*time.Hour || left < 23*time.Hour {
		t.Fatalf("%s left", left)
	}
	p = b.post(s.base+"/register/manual", s.base, url.Values{"address": {"1.0.0.1"}, "ttl": {"1d"}})
	mustContain(t, p, "1.0.0.1/32 in office, until")

	// A member of users alone gets that rule: 12 hours, no manual entry.
	idp.signInAs("uma", "users")
	b = newBrowser(t, "8.8.8.10")
	p = b.get(s.base + "/")
	mustContain(t, p, "Registers them in office for 12 hours.")
	mustNotContain(t, p, "Enter an address")
	p = b.post(s.base+"/register/manual", s.base, url.Values{"address": {"1.0.0.2"}, "ttl": {"1h"}})
	if p.status != http.StatusForbidden {
		t.Fatalf("manual entry without a manual rule: %d", p.status)
	}
}

// A rule without private=yes refuses private addresses itself; one with it
// leaves them to the realm's rules.
func TestPrivateAddresses(t *testing.T) {
	if env.skip != "" {
		t.Skip(env.skip)
	}
	idp := newFakeOIDC(t)
	s := startSite(t, with(idp.env(), map[string]string{
		"IPVALET_SSO_RULE_VPN": "group=vpn-users realm=vpn max_ttl=30d manual=yes",
		"IPVALET_SSO_RULE_LAN": "group=lan realm=office max_ttl=1d manual=yes private=yes",
	}))
	idp.signInAs("pia", "vpn-users", "lan")
	b := newBrowser(t, "192.168.1.10")
	p := b.get(s.base + "/")
	mustContain(t, p, "192.168.1.10", `class="tag private-tag">private`)
	p = b.post(s.base+"/register", s.base, url.Values{})
	// vpn: refused by sso-web. office: sent on; the realm's seeded IP rules refuse it.
	mustContain(t, p, "Nothing was registered", "192.168.1.10/32 in vpn: vpn does not accept private addresses.",
		"192.168.1.10/32 in office: office does not accept this address.")
	p = b.post(s.base+"/register/manual", s.base, url.Values{"address": {"fd00:1::/64"}, "ttl": {"1d"}})
	mustContain(t, p, "fd00:1::/64 in vpn: vpn does not accept private addresses.")
	p = b.post(s.base+"/register/manual", s.base, url.Values{"address": {"1.0.0.1"}, "ttl": {"1d"}})
	mustContain(t, p, "Registered", "1.0.0.1/32 in office", "1.0.0.1/32 in vpn")
}

// The page's /status follows entries as the worker applies or refuses them,
// and a refusal is explained, and audited by the API.
func TestLiveStatus(t *testing.T) {
	if env.skip != "" {
		t.Skip(env.skip)
	}
	idp := newFakeOIDC(t)
	s := startSite(t, with(idp.env(), map[string]string{"IPVALET_SSO_RULE_VPN": "group=vpn-users realm=vpn max_ttl=1d"}))
	idp.signInAs("liv", "vpn-users")
	b := newBrowser(t, "8.8.8.20")
	if p := b.get(s.base + "/"); strings.Contains(p.body, `private-tag">private`) {
		t.Fatal("a public address tagged private")
	}
	p := b.post(s.base+"/register", s.base, url.Values{})
	mustContain(t, p, `data-state="pending"`, "Being applied", `src="/static/status.js"`)
	status := func() map[string]string {
		t.Helper()
		p := b.get(s.base + "/status")
		var out struct {
			Entries []map[string]string `json:"entries"`
		}
		if err := json.Unmarshal([]byte(p.body), &out); err != nil || p.status != 200 || len(out.Entries) != 1 {
			t.Fatalf("%d %s", p.status, p.body)
		}
		return out.Entries[0]
	}
	if e := status(); e["state"] != "pending" || e["label"] != "Being applied" || e["detail"] != "" {
		t.Fatalf("%v", e)
	}
	// The worker applies the current revision.
	st, ds := call(env.api, env.workerKey, "GET", "/v1/worker/desired-state", nil)
	if st != 200 {
		t.Fatalf("desired state: %d %v", st, ds)
	}
	report := func(rejected ...map[string]any) {
		t.Helper()
		if rejected == nil {
			rejected = []map[string]any{}
		}
		if st, out := call(env.api, env.workerKey, "POST", "/v1/worker/status", map[string]any{"instance": "fw-1",
			"revision": ds["revision"], "generated_at": ds["generated_at"], "rejected": rejected}); st != 200 {
			t.Fatalf("report: %d %v", st, out)
		}
	}
	report()
	if e := status(); e["state"] != "active" || e["label"] != "Active" {
		t.Fatalf("%v", e)
	}
	// Now it refuses it: the page explains, the API audits.
	report(map[string]any{"prefix": "8.8.8.20/32", "code": "no_matching_rule", "detail": "no rule takes realm vpn"})
	if e := status(); e["state"] != "rejected" || e["label"] != "Refused" ||
		e["detail"] != "Firewall is not set up to take this address." {
		t.Fatalf("%v", e)
	}
	st, audit := call(env.api, env.adminKey, "GET", "/v1/admin/audit?action=entry.reject&realm=vpn", nil)
	found := false
	for _, it := range audit["items"].([]any) {
		r := it.(map[string]any)
		d := r["details"].(map[string]any)
		if r["user"] == "liv" && r["prefix"] == "8.8.8.20/32" && d["code"] == "no_matching_rule" && d["detail"] == "no rule takes realm vpn" {
			found = true
		}
	}
	if st != 200 || !found {
		t.Fatalf("no audit row: %d %v", st, audit)
	}
	report() // leave the worker with nothing refused, for other tests
	// /status needs a session: without one, it sends the browser to sign in.
	noFollow := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := noFollow.Get(s.base + "/status")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusSeeOther || !strings.HasPrefix(resp.Header.Get("Location"), "/login?next=") {
		t.Fatalf("status without a session: %d %s", resp.StatusCode, resp.Header.Get("Location"))
	}
}

// The device panel says whether the person's own registrations cover the
// device's addresses: the connection's, at once, and the one the other
// family's detection host saw, through /status with its proof. The site's
// Continue button leads once the device is registered.
func TestDevicePanel(t *testing.T) {
	if env.skip != "" {
		t.Skip(env.skip)
	}
	idp := newFakeOIDC(t)
	s := startSite(t, with(idp.env(), rulesEnv(map[string]string{
		"IPVALET_SSO_CONTINUE_URL":   "https://dash.example.com/home?tab=1",
		"IPVALET_SSO_CONTINUE_LABEL": "Open the dashboard",
	})))
	// Someone else registers the address first: that is not dev's.
	idp.signInAs("eve", "vpn-users")
	eve := newBrowser(t, "8.8.4.6")
	eve.get(s.base + "/")
	mustContain(t, eve.post(s.base+"/register", s.base, url.Values{}), "8.8.4.6/32 in vpn")

	idp.signInAs("dev", "vpn-users")
	b := newBrowser(t, "8.8.4.6")
	home := b.get(s.base + "/")
	// The page says it is checking until its script has asked for the IPv6
	// address; without scripts, it shows what is known.
	mustContain(t, home, "This device", `data-state="checking"`, "Checking this device", `data-fallback-state="none"`,
		`<noscript><div class="verdict" data-state="none"`, "You have not registered its address.",
		`<button data-device-button>Register my addresses</button>`,
		`<a class="button secondary" href="https://dash.example.com/home?tab=1" data-continue>Open the dashboard<span`)
	mustNotContain(t, home, "this device Revoke")

	type device struct {
		State, Title, Line, Button string
		Families                   []struct {
			Family, Level string
			Prefixes      []string
			Places        []map[string]string
		}
	}
	status := func(proofs ...string) device {
		t.Helper()
		q := url.Values{"proof": proofs}
		p := b.get(s.base + "/status?" + q.Encode())
		var out struct{ Device device }
		if err := json.Unmarshal([]byte(p.body), &out); err != nil || p.status != 200 {
			t.Fatalf("%d %s", p.status, p.body)
		}
		return out.Device
	}
	if d := status(); d.State != "none" || len(d.Families) != 1 || d.Families[0].Family != "ipv4" ||
		d.Families[0].Level != "none" || len(d.Families[0].Prefixes) != 0 {
		t.Fatalf("before registering: %+v", d)
	}

	// dev registers the IPv4 address; the IPv6 one, detected later, is not.
	mustContain(t, b.post(s.base+"/register", s.base, url.Values{}), "8.8.4.6/32 in vpn")
	proof := detect(t, s, detectToken(t, b.get(s.base+"/")), "2a00:1450:4001:80b::6")["proof"]
	d := status(proof)
	if d.State != "pending" || len(d.Families) != 2 || d.Families[0].Level != "pending" ||
		d.Families[0].Prefixes[0] != "8.8.4.6/32" || d.Families[1].Level != "none" || d.Button != "Register IPv6 and renew IPv4" {
		t.Fatalf("after registering IPv4: %+v", d)
	}
	if pl := d.Families[0].Places; len(pl) != 1 || pl[0]["where"] != "vpn" || pl[0]["state"] != "pending" || pl[0]["id"] == "" {
		t.Fatalf("places: %v", pl)
	}
	// Once applied, IPv4 is active and IPv6 still missing.
	st, ds := call(env.api, env.workerKey, "GET", "/v1/worker/desired-state", nil)
	if st != 200 {
		t.Fatalf("desired state: %d %v", st, ds)
	}
	if st, out := call(env.api, env.workerKey, "POST", "/v1/worker/status", map[string]any{"instance": "fw-1",
		"revision": ds["revision"], "generated_at": ds["generated_at"], "rejected": []any{}}); st != 200 {
		t.Fatalf("report: %d %v", st, out)
	}
	if d := status(proof); d.State != "partly" || d.Title != "Partly registered" ||
		d.Line != "IPv6 is not registered, so sites you reach over IPv6 may not let you in." {
		t.Fatalf("applied: %+v", d)
	}
	// Without the proof, only the connection's address is known.
	if d := status(); d.State != "registered" || d.Line[:len("Active in vpn until")] != "Active in vpn until" ||
		d.Button != "Renew my address" {
		t.Fatalf("IPv4 alone: %+v", d)
	}
	// Someone else's proof, or a forged one, adds nothing.
	idp.signInAs("finn", "vpn-users")
	finn := newBrowser(t, "8.8.4.7")
	finnsProof := detect(t, s, detectToken(t, finn.get(s.base+"/")), "2a00:1450:4001:80b::7")["proof"]
	if d := status(finnsProof, "garbage"); len(d.Families) != 1 || d.State != "registered" {
		t.Fatalf("another session's proof: %+v", d)
	}

	// The list marks the registration that covers the device, and puts it first.
	mustContain(t, b.post(s.base+"/register/manual", s.base, url.Values{"address": {"1.0.0.9"}, "ttl": {"1d"}}),
		"Registered", "1.0.0.9/32 in vpn")
	home = b.get(s.base + "/")
	txt := text(home.body)
	if strings.Count(home.body, `class="tag device-tag"`) != 1 ||
		!strings.Contains(txt, "8.8.4.6/32 this device Revoke") || strings.Index(txt, "8.8.4.6/32") > strings.Index(txt, "1.0.0.9/32") {
		t.Fatalf("list:\n%s", txt)
	}
	// Registering leads while the page checks the device's other address;
	// the page's script swaps the buttons once it knows.
	mustContain(t, home, `<noscript><div class="verdict" data-state="registered"`,
		`<button data-device-button>Renew my address</button>`,
		`<a class="button secondary" href="https://dash.example.com/home?tab=1" data-continue>Open the dashboard<span`)
	// With nothing more to detect, the page knows at once: Continue leads.
	idp.signInAs("dev", "vpn-users")
	quick := startSite(t, with(idp.env(), rulesEnv(map[string]string{
		"IPVALET_SSO_DETECT_V6_URL": "", "IPVALET_SSO_CONTINUE_URL": "https://dash.example.com/",
	})))
	home = newBrowser(t, "8.8.4.6").get(quick.base + "/")
	mustContain(t, home, `<div class="verdict" data-state="registered"`,
		`<button data-device-button class="secondary">Renew my address</button>`,
		`<a class="button" href="https://dash.example.com/" data-continue>Continue<span`)
	mustNotContain(t, home, "Checking this device")
}

// sso-web reaches the API through an ingress that requires a client
// certificate; without one, the ingress turns it away.
func TestThroughMutualTLSProxy(t *testing.T) {
	if env.skip != "" {
		t.Skip(env.skip)
	}
	serverCA, clientCA := tlsclienttest.NewCA(t, "ingress CA"), tlsclienttest.NewCA(t, "clients CA")
	proxy := tlsclienttest.Proxy(t, env.api, serverCA, clientCA)
	certPEM, keyPEM := clientCA.Issue(t, "sso-web", false)
	idp := newFakeOIDC(t)
	idp.signInAs("tia", "vpn-users")
	vars := with(idp.env(), map[string]string{
		"IPVALET_SSO_RULE_VPN": "group=vpn-users realm=vpn max_ttl=1d",
		"IPVALET_SSO_API_URL":  proxy,
		"IPVALET_SSO_API_CA":   string(serverCA.PEM),
	})

	s := startSite(t, with(vars, map[string]string{
		"IPVALET_SSO_API_CLIENT_CERT": string(certPEM), "IPVALET_SSO_API_CLIENT_KEY": string(keyPEM)}))
	b := newBrowser(t, "8.8.8.50")
	b.get(s.base + "/")
	p := b.post(s.base+"/register", s.base, url.Values{})
	mustContain(t, p, "Registered", "8.8.8.50/32 in vpn, until")

	s = startSite(t, vars)
	b = newBrowser(t, "8.8.8.51")
	b.get(s.base + "/")
	p = b.post(s.base+"/register", s.base, url.Values{})
	mustContain(t, p, "8.8.8.51/32 in vpn: The registration service is unavailable right now.")
}
