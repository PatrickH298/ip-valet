package auth

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/PatrickH298/ip-valet/dashboard/internal/oidctest"
	"github.com/PatrickH298/ip-valet/dashboard/internal/seal"
)

// oidcSite is a dashboard-like site signing in with OpenID Connect against
// a fake provider. Its pages say who is signed in; its sign-in page prints
// the view.
type oidcSite struct {
	t   *testing.T
	idp *oidctest.Provider
	o   *OIDC
	URL string
	c   *http.Client
	log *syncBuffer
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func newOIDCSite(t *testing.T, mod func(*OIDCConfig)) *oidcSite {
	t.Helper()
	idp := oidctest.New(t)
	cfg := OIDCConfig{Issuer: idp.URL, ClientID: idp.ClientID, ClientSecret: idp.Secret,
		Scopes: []string{"openid", "profile", "email"}, UsernameClaim: "preferred_username", GroupsClaim: "groups",
		AllowedUsers: []string{"carol"}, AllowedGroups: []string{"Network Admins"}}
	if mod != nil {
		mod(&cfg)
	}
	s := &oidcSite{t: t, idp: idp, log: &syncBuffer{}}
	var handler http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { handler.ServeHTTP(w, r) }))
	t.Cleanup(srv.Close)
	s.URL = srv.URL
	pub, _ := url.Parse(srv.URL)
	s.o = &OIDC{Config: cfg, PublicURL: pub, Sessions: NewSessions(time.Hour, time.Hour), Cookies: CookiesAuto,
		Sealer: seal.New(), Log: slog.New(slog.NewTextHandler(s.log, &slog.HandlerOptions{Level: slog.LevelDebug})),
		Render: func(w http.ResponseWriter, _ *http.Request, status int, v LoginView) {
			w.WriteHeader(status)
			fmt.Fprintf(w, "sign-in page\nerror: %s\nnotice: %s\nprovider: %s\nstart: %s\nsign out: %s\n",
				v.Error, v.Notice, v.Provider, v.StartURL, v.SignOutURL)
		}}
	mux := http.NewServeMux()
	s.o.Routes(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		id := s.o.Identify(r)
		if id == nil {
			s.o.Challenge(w, r)
			return
		}
		fmt.Fprintf(w, "hello %s at %s\n", id.Name, r.URL.RequestURI())
	})
	handler = mux
	jar, _ := cookiejar.New(nil)
	s.c = &http.Client{Jar: jar, Timeout: 10 * time.Second}
	return s
}

type resp struct {
	Status int
	Body   string
	URL    *url.URL
}

func (s *oidcSite) do(method, u string) resp {
	s.t.Helper()
	if strings.HasPrefix(u, "/") {
		u = s.URL + u
	}
	req, _ := http.NewRequest(method, u, nil)
	res, err := s.c.Do(req)
	if err != nil {
		s.t.Fatalf("%s %s: %v", method, u, err)
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return resp{Status: res.StatusCode, Body: string(b), URL: res.Request.URL}
}

func (s *oidcSite) get(u string) resp { s.t.Helper(); return s.do("GET", u) }

func (r resp) must(t *testing.T, status int, snippets ...string) resp {
	t.Helper()
	if r.Status != status {
		t.Fatalf("%s: status %d, want %d\n%s", r.URL, r.Status, status, r.Body)
	}
	for _, s := range snippets {
		if !strings.Contains(r.Body, s) {
			t.Fatalf("%s: no %q in\n%s", r.URL, s, r.Body)
		}
	}
	return r
}

// cookie returns the named cookie the browser holds for the site.
func (s *oidcSite) cookie(name string) *http.Cookie {
	u, _ := url.Parse(s.URL)
	for _, c := range s.c.Jar.Cookies(u) {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestOIDCSignInByGroup(t *testing.T) {
	s := newOIDCSite(t, nil)
	s.idp.SignInAs("alice", "users", "Network Admins")
	r := s.get("/entries?realm=office").must(t, 200, "hello alice at /entries?realm=office")
	if r.URL.String() != s.URL+"/entries?realm=office" {
		t.Fatalf("ended at %s", r.URL)
	}
	if s.cookie(plainSessionCookie) == nil {
		t.Fatal("no session cookie")
	}
	if s.cookie(plainOIDCCookie) != nil {
		t.Fatal("the round-trip cookie is left behind")
	}
	if !strings.Contains(s.log.String(), `allowed_as="group Network Admins"`) {
		t.Fatalf("log:\n%s", s.log)
	}
	// Signed in, pages need no new round trip, and the sign-in page moves on.
	s.idp.Refuse("access_denied")
	s.get("/realms").must(t, 200, "hello alice at /realms")
	if r := s.get("/login?next=/workers"); r.URL.Path != "/workers" {
		t.Fatalf("/login when signed in: %s", r.URL)
	}
}

func TestOIDCSignInByUser(t *testing.T) {
	s := newOIDCSite(t, nil)
	s.idp.SignInAs("carol") // no groups claim at all
	s.get("/").must(t, 200, "hello carol at /")
	if !strings.Contains(s.log.String(), "allowed_as=user") {
		t.Fatalf("log:\n%s", s.log)
	}
}

func TestOIDCRefused(t *testing.T) {
	for _, tc := range []struct {
		name      string
		user      string
		groups    []string
		logReason string
	}{
		{"no allowed group", "mallory", []string{"users", "network admins"}, "neither the user nor any of their groups"},
		{"no groups claim", "mallory", nil, `the provider sent no \"groups\" claim`},
		{"user name of another case", "Carol", []string{"users"}, "neither the user"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newOIDCSite(t, func(c *OIDCConfig) { c.LogoutURL, _ = url.Parse("https://idp.example.com/end-session/") })
			s.idp.SignInAs(tc.user, tc.groups...)
			s.get("/").must(t, 403, "as "+tc.user+", but this account may not use the dashboard",
				"sign out: https://idp.example.com/end-session/")
			if s.cookie(plainSessionCookie) != nil || s.o.Sessions.Len() != 0 {
				t.Fatal("a refused person got a session")
			}
			if l := s.log.String(); !strings.Contains(l, "sign-in refused") || !strings.Contains(l, tc.logReason) {
				t.Fatalf("log:\n%s", l)
			}
		})
	}
}

func TestOIDCClaimsFromUserinfo(t *testing.T) {
	s := newOIDCSite(t, nil)
	s.idp.ClaimsInUserinfo("preferred_username", "groups")
	s.idp.SignInAs("alice", "Network Admins")
	s.get("/").must(t, 200, "hello alice at /")
}

func TestOIDCUsernameClaim(t *testing.T) {
	s := newOIDCSite(t, func(c *OIDCConfig) {
		c.UsernameClaim, c.AllowedUsers, c.AllowedGroups = "email", []string{"dave@example.com"}, nil
	})
	s.idp.SetClaims(map[string]any{"email": "dave@example.com", "email_verified": false})
	s.get("/").must(t, 403, "has not verified the email address dave@example.com")
	s.idp.SetClaims(map[string]any{"email": "dave@example.com", "email_verified": true})
	s.get("/").must(t, 200, "hello dave@example.com")
}

func TestOIDCUnusableUserName(t *testing.T) {
	s := newOIDCSite(t, nil)
	s.idp.SignInAs("ali:ce", "Network Admins")
	s.get("/").must(t, 403, "sent a user name the dashboard cannot use: it must not contain a colon")
	s.idp.SetClaims(map[string]any{"groups": []string{"Network Admins"}})
	s.get("/").must(t, 502, "could not be used")
	if !strings.Contains(s.log.String(), `has a \"preferred_username\" claim`) {
		t.Fatalf("log:\n%s", s.log)
	}
}

func TestOIDCProviderRefuses(t *testing.T) {
	s := newOIDCSite(t, nil)
	s.idp.Refuse("access_denied")
	s.get("/").must(t, 403, "did not sign you in: Policy denied access.")
}

func TestOIDCBadIDToken(t *testing.T) {
	for _, tc := range []struct {
		name   string
		tamper func(map[string]any)
		log    string
	}{
		{"nonce", func(c map[string]any) { c["nonce"] = "forged" }, "nonce does not match"},
		{"audience", func(c map[string]any) { c["aud"] = "another-client" }, "verifying the ID token"},
		{"expired", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, "verifying the ID token"},
		{"issuer", func(c map[string]any) { c["iss"] = "https://elsewhere.example" }, "verifying the ID token"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := newOIDCSite(t, nil)
			s.idp.SignInAs("alice", "Network Admins")
			s.idp.Tamper(tc.tamper)
			s.get("/").must(t, 502, "could not be used")
			if s.o.Sessions.Len() != 0 {
				t.Fatal("a session from a bad token")
			}
			if !strings.Contains(s.log.String(), tc.log) {
				t.Fatalf("log:\n%s", s.log)
			}
		})
	}
}

// TestOIDCRoundTrip checks the callback's ties to the browser that began
// sign-in, step by step.
func TestOIDCRoundTrip(t *testing.T) {
	s := newOIDCSite(t, nil)
	s.idp.SignInAs("alice", "Network Admins")
	noFollow := func(c *http.Client) *http.Client {
		cc := *c
		cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		return &cc
	}
	step := func(c *http.Client, u string) *url.URL {
		t.Helper()
		res, err := noFollow(c).Get(u)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		loc, err := res.Request.URL.Parse(res.Header.Get("Location"))
		if err != nil || res.Header.Get("Location") == "" {
			t.Fatalf("%s: %d without a redirect", u, res.StatusCode)
		}
		return loc
	}
	// Signed out: to the start of sign-in, at the public URL.
	start := step(s.c, s.URL+"/realms/office")
	if start.String() != s.URL+"/auth/login?next=%2Frealms%2Foffice" {
		t.Fatalf("challenge: %s", start)
	}
	authorize := step(s.c, start.String())
	if !strings.HasPrefix(authorize.String(), s.idp.URL+"/authorize?") ||
		authorize.Query().Get("redirect_uri") != s.URL+"/auth/callback" {
		t.Fatalf("to the provider: %s", authorize)
	}
	callback := step(s.c, authorize.String())

	// A callback in another browser, without the round-trip cookie.
	jar, _ := cookiejar.New(nil)
	other := &http.Client{Jar: jar, Timeout: 10 * time.Second}
	res, err := other.Get(callback.String())
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.StatusCode != 400 || !strings.Contains(string(b), "in another browser") {
		t.Fatalf("callback in another browser: %d %s", res.StatusCode, b)
	}

	// The right browser, with a state that is not the one it sent.
	q := callback.Query()
	q.Set("state", "forged")
	wrong := *callback
	wrong.RawQuery = q.Encode()
	s.get(wrong.String()).must(t, 400, "did not match this browser's request")
	// The round-trip cookie is gone after any callback, so the real one
	// fails too and nobody is signed in.
	s.get(callback.String()).must(t, 400, "Sign in again")
	if s.o.Sessions.Len() != 0 {
		t.Fatal("signed in")
	}
}

func TestOIDCSafeNext(t *testing.T) {
	s := newOIDCSite(t, nil)
	s.idp.SignInAs("alice", "Network Admins")
	r := s.get("/auth/login?next=//evil.example/x").must(t, 200, "hello alice at /")
	if r.URL.String() != s.URL+"/" {
		t.Fatalf("ended at %s", r.URL)
	}
}

func TestOIDCSignOut(t *testing.T) {
	s := newOIDCSite(t, nil)
	s.idp.SignInAs("alice", "Network Admins")
	s.get("/").must(t, 200, "hello alice")
	s.do("POST", "/logout").must(t, 200, "You have signed out of the dashboard", "start: /auth/login")
	if s.o.Sessions.Len() != 0 || s.cookie(plainSessionCookie) != nil {
		t.Fatal("still signed in")
	}
	s.get("/login").must(t, 200, "sign-in page", "provider: "+strings.TrimPrefix(s.idp.URL, "http://"))

	// With a sign-out page at the provider, Sign out leads there.
	s = newOIDCSite(t, nil)
	s.o.Config.LogoutURL, _ = url.Parse(s.idp.EndSessionURL())
	s.idp.SignInAs("alice", "Network Admins")
	s.get("/").must(t, 200, "hello alice")
	r := s.do("POST", "/logout").must(t, 200, "signed out of the provider")
	if r.URL.String() != s.idp.EndSessionURL() || s.o.Sessions.Len() != 0 {
		t.Fatalf("after sign-out: %s, %d sessions", r.URL, s.o.Sessions.Len())
	}
}

func TestOIDCProviderDown(t *testing.T) {
	s := newOIDCSite(t, nil)
	down := httptest.NewServer(http.NotFoundHandler())
	down.Close()
	s.o.Config.Issuer = down.URL
	if err := s.o.Check(context.Background()); err == nil {
		t.Fatal("Check passed with the provider down")
	}
	s.get("/").must(t, 502, "could not be reached")
	// Discovery is retried until it works.
	s.o.Config.Issuer = s.idp.URL
	s.idp.SignInAs("alice", "Network Admins")
	s.get("/").must(t, 200, "hello alice")
}

func TestOIDCIssuerMismatch(t *testing.T) {
	s := newOIDCSite(t, nil)
	s.o.Config.Issuer = s.idp.URL + "/"
	err := s.o.Check(context.Background())
	if err == nil || !strings.Contains(err.Error(), "did not match") {
		t.Fatalf("Check: %v", err)
	}
}

func TestAllows(t *testing.T) {
	c := OIDCConfig{AllowedUsers: []string{"carol"}, AllowedGroups: []string{"Network Admins", "ops"}}
	for _, tc := range []struct {
		user   string
		groups []string
		why    string
		ok     bool
	}{
		{"carol", nil, "user", true},
		{"Carol", nil, "", false},
		{"alice", []string{"users", "ops"}, "group ops", true},
		{"alice", []string{"network admins", "Network"}, "", false},
		{"alice", []string{"Network Admins"}, "group Network Admins", true},
		{"", nil, "", false},
	} {
		why, ok := c.Allows(tc.user, tc.groups)
		if why != tc.why || ok != tc.ok {
			t.Errorf("Allows(%q, %q) = %q, %v; want %q, %v", tc.user, tc.groups, why, ok, tc.why, tc.ok)
		}
	}
}
