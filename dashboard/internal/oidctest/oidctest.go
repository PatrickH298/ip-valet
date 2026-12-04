// Package oidctest is a minimal OpenID Connect provider for tests:
// discovery, an authorize endpoint that signs in whoever the test names, a
// token endpoint that checks the client, redirect URI and PKCE, RS256 ID
// tokens, JWKS and userinfo.
package oidctest

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"maps"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// Provider is a running OpenID Connect provider.
type Provider struct {
	URL      string // the issuer
	ClientID string
	Secret   string

	srv *httptest.Server
	key *rsa.PrivateKey

	mu               sync.Mutex
	claims           map[string]any // about the person signed in next, besides sub
	claimsInUserinfo []string       // claims kept out of the ID token
	refuse           string         // answer authorize requests with this error
	tamper           func(map[string]any)
	codes            map[string]code
	tokens           map[string]map[string]any
}

type code struct {
	nonce, challenge, redirect string
	claims                     map[string]any
}

// New starts a provider, stopped when the test ends.
func New(t testing.TB) *Provider {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p := &Provider{ClientID: "ip-valet-dashboard", Secret: "s3cret", key: key, codes: map[string]code{},
		tokens: map[string]map[string]any{}}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /.well-known/openid-configuration", p.discovery)
	mux.HandleFunc("GET /authorize", p.authorize)
	mux.HandleFunc("POST /token", p.token)
	mux.HandleFunc("GET /jwks", p.jwks)
	mux.HandleFunc("GET /userinfo", p.userinfo)
	mux.HandleFunc("GET /end-session", func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("signed out of the provider\n"))
	})
	p.srv = httptest.NewServer(mux)
	p.URL = p.srv.URL
	t.Cleanup(p.srv.Close)
	return p
}

// SignInAs sets who the next sign-in is: preferred_username user, and groups
// (none: no groups claim at all).
func (p *Provider) SignInAs(user string, groups ...string) {
	c := map[string]any{"preferred_username": user}
	if groups != nil {
		c["groups"] = groups
	}
	p.SetClaims(c)
}

// SetClaims sets the claims about the person signed in next, besides sub.
func (p *Provider) SetClaims(c map[string]any) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.claims = maps.Clone(c)
}

// ClaimsInUserinfo keeps the named claims out of ID tokens; userinfo still
// has them, as many providers do with profile and group claims.
func (p *Provider) ClaimsInUserinfo(names ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.claimsInUserinfo = names
}

// Refuse makes the authorize endpoint send people back with this OAuth
// error, such as access_denied; "" signs them in again.
func (p *Provider) Refuse(oauthError string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.refuse = oauthError
}

// Tamper changes every ID token's claims before they are signed.
func (p *Provider) Tamper(f func(claims map[string]any)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.tamper = f
}

// EndSessionURL is a sign-out page on the provider.
func (p *Provider) EndSessionURL() string { return p.URL + "/end-session" }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (p *Provider) discovery(w http.ResponseWriter, _ *http.Request) {
	u := p.URL
	writeJSON(w, 200, map[string]any{
		"issuer": u, "authorization_endpoint": u + "/authorize", "token_endpoint": u + "/token",
		"jwks_uri": u + "/jwks", "userinfo_endpoint": u + "/userinfo", "end_session_endpoint": u + "/end-session",
		"response_types_supported": []string{"code"}, "subject_types_supported": []string{"public"},
		"id_token_signing_alg_values_supported": []string{"RS256"}, "code_challenge_methods_supported": []string{"S256"},
	})
}

func (p *Provider) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if q.Get("client_id") != p.ClientID || q.Get("response_type") != "code" || q.Get("code_challenge_method") != "S256" ||
		q.Get("code_challenge") == "" || q.Get("nonce") == "" || q.Get("state") == "" ||
		!strings.Contains(" "+q.Get("scope")+" ", " openid ") {
		http.Error(w, "bad authorization request: "+r.URL.RawQuery, http.StatusBadRequest)
		return
	}
	back, err := url.Parse(q.Get("redirect_uri"))
	if err != nil || back.Host == "" {
		http.Error(w, "bad redirect_uri", http.StatusBadRequest)
		return
	}
	bq := back.Query()
	bq.Set("state", q.Get("state"))
	p.mu.Lock()
	if p.refuse != "" {
		bq.Set("error", p.refuse)
		bq.Set("error_description", "Policy denied access.")
	} else {
		claims := maps.Clone(p.claims)
		user, _ := claims["preferred_username"].(string)
		claims["sub"] = "sub-" + user
		c := randomString()
		p.codes[c] = code{nonce: q.Get("nonce"), challenge: q.Get("code_challenge"), redirect: q.Get("redirect_uri"),
			claims: claims}
		bq.Set("code", c)
	}
	p.mu.Unlock()
	back.RawQuery = bq.Encode()
	http.Redirect(w, r, back.String(), http.StatusFound)
}

func (p *Provider) token(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	id, secret, ok := r.BasicAuth()
	if !ok {
		id, secret = r.PostForm.Get("client_id"), r.PostForm.Get("client_secret")
	}
	if id != p.ClientID || secret != p.Secret {
		writeJSON(w, 401, map[string]any{"error": "invalid_client"})
		return
	}
	p.mu.Lock()
	c, found := p.codes[r.PostForm.Get("code")]
	delete(p.codes, r.PostForm.Get("code"))
	inUserinfo, tamper := p.claimsInUserinfo, p.tamper
	p.mu.Unlock()
	sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
	if !found || r.PostForm.Get("grant_type") != "authorization_code" || r.PostForm.Get("redirect_uri") != c.redirect ||
		base64.RawURLEncoding.EncodeToString(sum[:]) != c.challenge {
		writeJSON(w, 400, map[string]any{"error": "invalid_grant"})
		return
	}
	now := time.Now()
	idClaims := map[string]any{"iss": p.URL, "aud": p.ClientID, "iat": now.Unix(), "exp": now.Add(5 * time.Minute).Unix(),
		"nonce": c.nonce}
	for k, v := range c.claims {
		if !slices.Contains(inUserinfo, k) {
			idClaims[k] = v
		}
	}
	if tamper != nil {
		tamper(idClaims)
	}
	access := randomString()
	p.mu.Lock()
	p.tokens[access] = c.claims
	p.mu.Unlock()
	writeJSON(w, 200, map[string]any{"access_token": access, "token_type": "Bearer", "expires_in": 300,
		"id_token": p.sign(idClaims)})
}

func (p *Provider) jwks(w http.ResponseWriter, _ *http.Request) {
	pub := p.key.PublicKey
	writeJSON(w, 200, map[string]any{"keys": []any{map[string]any{
		"kty": "RSA", "kid": "k1", "use": "sig", "alg": "RS256",
		"n": base64.RawURLEncoding.EncodeToString(pub.N.Bytes()),
		"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(pub.E)).Bytes()),
	}}})
}

func (p *Provider) userinfo(w http.ResponseWriter, r *http.Request) {
	tok, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	p.mu.Lock()
	claims, ok := p.tokens[tok]
	p.mu.Unlock()
	if !ok {
		writeJSON(w, 401, map[string]any{"error": "invalid_token"})
		return
	}
	writeJSON(w, 200, claims)
}

// sign makes an RS256 JWT.
func (p *Provider) sign(claims map[string]any) string {
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	input := enc(map[string]any{"alg": "RS256", "kid": "k1", "typ": "JWT"}) + "." + enc(claims)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, p.key, crypto.SHA256, sum[:])
	if err != nil {
		panic(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func randomString() string {
	b := make([]byte, 18)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}
