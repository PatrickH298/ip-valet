package auth

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/PatrickH298/ip-valet/dashboard/internal/seal"
)

// OIDCConfig configures sign-in with OpenID Connect, which replaces the
// local login when Issuer is set.
type OIDCConfig struct {
	Issuer        string // the provider's issuer URL, exactly as the provider names itself
	ClientID      string
	ClientSecret  string // empty for a public client (PKCE only)
	Scopes        []string
	UsernameClaim string   // the claim that names the person, such as preferred_username
	GroupsClaim   string   // the claim that lists their groups
	AllowedUsers  []string // user names let in
	AllowedGroups []string // members of these groups are let in
	LogoutURL     *url.URL // where Sign out leads, to end the provider's session too; nil: the dashboard's signed-out page
}

// Enabled reports whether sign-in with OpenID Connect is configured.
func (c OIDCConfig) Enabled() bool { return c.Issuer != "" }

// Allows reports whether a person may use the dashboard, and why: their
// user name is allowed ("user"), or one of their groups is ("group <name>").
// Names compare exactly, so Admins and admins differ.
func (c OIDCConfig) Allows(user string, groups []string) (string, bool) {
	if slices.Contains(c.AllowedUsers, user) {
		return "user", true
	}
	for _, g := range groups {
		if slices.Contains(c.AllowedGroups, g) {
			return "group " + g, true
		}
	}
	return "", false
}

// Paths of the OpenID Connect sign-in. The provider must accept the public
// URL followed by CallbackPath as a redirect URI.
const (
	StartPath    = "/auth/login"
	CallbackPath = "/auth/callback"
)

// OIDC signs people in with OpenID Connect: the authorization code flow with
// PKCE, state and nonce. The user name and groups come from the ID token, or
// from the userinfo endpoint when the token lacks them. Only the users and
// groups the configuration allows are let in; they get a session like the
// local login's, and are audited under their user name.
type OIDC struct {
	Config    OIDCConfig
	PublicURL *url.URL // where browsers reach the dashboard; the callback is under it
	Sessions  *Sessions
	Cookies   CookieMode // when the session and round-trip cookies are Secure
	Sealer    *seal.Sealer
	Log       *slog.Logger
	Render    LoginRenderer
	HTTP      *http.Client // for calls to the provider; nil: a client with a 15-second timeout

	mu       sync.Mutex
	provider *oidc.Provider
	verifier *oidc.IDTokenVerifier
	oauth    *oauth2.Config
}

// loginTTL bounds a round trip through the provider.
const loginTTL = 10 * time.Minute

// maxNext bounds the page remembered across the round trip.
const maxNext = 2048

// ProviderName is the provider's host, as pages name it.
func (o *OIDC) ProviderName() string {
	if u, err := url.Parse(o.Config.Issuer); err == nil && u.Host != "" {
		return u.Host
	}
	return "the sign-in service"
}

// Check contacts the provider: discovery, which also fetches its settings.
func (o *OIDC) Check(ctx context.Context) error {
	_, _, err := o.discover(ctx)
	return err
}

func (o *OIDC) client() *http.Client {
	if o.HTTP != nil {
		return o.HTTP
	}
	return &http.Client{Timeout: 15 * time.Second}
}

func (o *OIDC) ctx(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, o.client())
}

// discover finds the provider's endpoints when first needed, and again
// until discovery succeeds.
func (o *OIDC) discover(ctx context.Context) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.provider != nil {
		return o.oauth, o.verifier, nil
	}
	p, err := oidc.NewProvider(o.ctx(ctx), o.Config.Issuer)
	if err != nil {
		return nil, nil, fmt.Errorf("discovering %s: %w", o.Config.Issuer, err)
	}
	o.provider = p
	o.verifier = p.Verifier(&oidc.Config{ClientID: o.Config.ClientID})
	o.oauth = &oauth2.Config{
		ClientID: o.Config.ClientID, ClientSecret: o.Config.ClientSecret, Endpoint: p.Endpoint(),
		RedirectURL: o.PublicURL.String() + CallbackPath, Scopes: o.Config.Scopes,
	}
	return o.oauth, o.verifier, nil
}

// Identify implements Provider.
func (o *OIDC) Identify(r *http.Request) *Identity {
	c := sessionCookie(r)
	if c == nil {
		return nil
	}
	name, ok := o.Sessions.Get(c.Value)
	if !ok {
		return nil
	}
	return &Identity{Name: name}
}

// Challenge implements Provider: it starts sign-in at the public URL, so the
// round trip begins and ends on the host the provider sends people back to.
func (o *OIDC) Challenge(w http.ResponseWriter, r *http.Request) {
	next := "/"
	if r.Method == http.MethodGet {
		next = r.URL.RequestURI()
	}
	http.Redirect(w, r, o.PublicURL.String()+o.startURL(next), http.StatusSeeOther)
}

func (o *OIDC) startURL(next string) string {
	if next == "/" || next == "" {
		return StartPath
	}
	return StartPath + "?next=" + url.QueryEscape(next)
}

// CanSignOut implements Provider.
func (o *OIDC) CanSignOut() bool { return true }

// Routes implements Provider.
func (o *OIDC) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /login", o.loginPage)
	mux.HandleFunc("GET /signed-out", o.signedOut)
	mux.HandleFunc("GET "+StartPath, o.begin)
	mux.HandleFunc("GET "+CallbackPath, o.callback)
	mux.HandleFunc("POST /logout", o.logout)
}

// page renders the sign-in page: a button that starts sign-in, with a
// message.
func (o *OIDC) page(w http.ResponseWriter, r *http.Request, status int, next string, v LoginView) {
	v.OIDC, v.Provider, v.Next, v.StartURL = true, o.ProviderName(), next, o.startURL(next)
	o.Render(w, r, status, v)
}

func (o *OIDC) loginPage(w http.ResponseWriter, r *http.Request) {
	next := SafeNext(r.URL.Query().Get("next"))
	if o.Identify(r) != nil {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	o.page(w, r, http.StatusOK, next, LoginView{})
}

func (o *OIDC) signedOut(w http.ResponseWriter, r *http.Request) {
	if o.Identify(r) != nil {
		http.Redirect(w, r, "/", http.StatusSeeOther)
		return
	}
	o.page(w, r, http.StatusOK, "/", LoginView{Notice: fmt.Sprintf("You have signed out of the dashboard. You may still "+
		"be signed in at %s, so signing in again may not ask for your password.", o.ProviderName())})
}

type oidcState struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"x"`
}

const (
	oidcPurpose = "oidc-login"
	// Names of the cookie that ties a round trip to the browser that began
	// it. A Secure cookie takes the __Host- prefix.
	secureOIDCCookie = "__Host-ipvalet-oidc"
	plainOIDCCookie  = "ipvalet-oidc"
)

// begin sends the browser to the provider.
func (o *OIDC) begin(w http.ResponseWriter, r *http.Request) {
	next := SafeNext(r.URL.Query().Get("next"))
	if len(next) > maxNext {
		next = "/"
	}
	if o.Identify(r) != nil {
		http.Redirect(w, r, next, http.StatusSeeOther)
		return
	}
	oc, _, err := o.discover(r.Context())
	if err != nil {
		o.Log.Error("cannot reach the OpenID Connect provider", "error", err.Error())
		o.page(w, r, http.StatusBadGateway, next, LoginView{Error: fmt.Sprintf("%s could not be reached. Try again in a "+
			"moment; if it keeps happening, the dashboard's log says why.", o.ProviderName())})
		return
	}
	st := oidcState{State: random(), Nonce: random(), Verifier: oauth2.GenerateVerifier(), Next: next}
	sealed, err := o.Sealer.Seal(oidcPurpose, loginTTL, st)
	if err != nil {
		o.Log.Error("starting sign-in", "error", err.Error())
		o.page(w, r, http.StatusInternalServerError, next, LoginView{Error: "Sign-in could not start."})
		return
	}
	secure := o.Cookies.Secure(r)
	name := plainOIDCCookie
	if secure {
		name = secureOIDCCookie
	}
	// Lax: the provider returns with a top-level GET, which carries Lax cookies.
	http.SetCookie(w, &http.Cookie{Name: name, Value: sealed, Path: "/", MaxAge: int(loginTTL / time.Second),
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
	http.Redirect(w, r, oc.AuthCodeURL(st.State, oidc.Nonce(st.Nonce), oauth2.S256ChallengeOption(st.Verifier)),
		http.StatusSeeOther)
}

// takeState reads and removes the round-trip cookie, under either name: the
// request that began it may have been plain HTTP or HTTPS.
func takeState(w http.ResponseWriter, r *http.Request) string {
	value := ""
	for _, name := range []string{secureOIDCCookie, plainOIDCCookie} {
		if c, err := r.Cookie(name); err == nil {
			if value == "" {
				value = c.Value
			}
			http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
				Secure: name == secureOIDCCookie, SameSite: http.SameSiteLaxMode})
		}
	}
	return value
}

// callback is where the provider sends the browser back.
func (o *OIDC) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	ip := ClientIPFrom(r.Context()).String()
	raw := takeState(w, r)
	var st oidcState
	if raw == "" || o.Sealer.Open(oidcPurpose, raw, &st) != nil {
		o.Log.Warn("OpenID Connect callback without a valid sign-in in progress", "client_ip", ip)
		o.page(w, r, http.StatusBadRequest, "/", LoginView{Error: "This sign-in was started too long ago, or in " +
			"another browser. Sign in again."})
		return
	}
	next := SafeNext(st.Next)
	if e := q.Get("error"); e != "" {
		o.Log.Warn("the OpenID Connect provider refused sign-in", "error", e, "description", q.Get("error_description"),
			"client_ip", ip)
		msg := fmt.Sprintf("%s did not sign you in (%s).", o.ProviderName(), e)
		if d := q.Get("error_description"); d != "" {
			msg = fmt.Sprintf("%s did not sign you in: %s", o.ProviderName(), d)
		}
		o.page(w, r, http.StatusForbidden, next, LoginView{Error: msg})
		return
	}
	if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(st.State)) != 1 {
		o.Log.Warn("OpenID Connect callback with the wrong state", "client_ip", ip)
		o.page(w, r, http.StatusBadRequest, next, LoginView{Error: "The sign-in response did not match this " +
			"browser's request. Sign in again."})
		return
	}
	id, err := o.identify(r.Context(), q.Get("code"), st)
	if err != nil {
		o.Log.Error("OpenID Connect sign-in failed", "error", err.Error(), "client_ip", ip)
		o.page(w, r, http.StatusBadGateway, next, LoginView{Error: fmt.Sprintf("The answer from %s could not be used. "+
			"Try again; if it keeps happening, the dashboard's log says why.", o.ProviderName())})
		return
	}
	refuse := func(msg string, args ...any) {
		v := LoginView{Error: msg}
		if o.Config.LogoutURL != nil {
			v.SignOutURL = o.Config.LogoutURL.String()
		}
		o.Log.Warn("sign-in refused", append([]any{"user", id.User, "groups", id.Groups, "client_ip", ip}, args...)...)
		o.page(w, r, http.StatusForbidden, next, v)
	}
	if err := ValidName(id.User); err != nil {
		refuse(fmt.Sprintf("%s sent a user name the dashboard cannot use: it %v.", o.ProviderName(), err),
			"reason", "the user name "+err.Error())
		return
	}
	if id.EmailUnverified {
		refuse(fmt.Sprintf("%s has not verified the email address %s.", o.ProviderName(), id.User),
			"reason", "email_verified is false")
		return
	}
	why, ok := o.Config.Allows(id.User, id.Groups)
	if !ok {
		reason := "neither the user nor any of their groups is allowed"
		if !id.HaveGroups {
			reason += fmt.Sprintf("; the provider sent no %q claim", o.Config.GroupsClaim)
		}
		refuse(fmt.Sprintf("You are signed in at %s as %s, but this account may not use the dashboard. Ask the "+
			"dashboard's administrator for access.", o.ProviderName(), id.User), "reason", reason)
		return
	}
	startSession(w, r, o.Sessions, o.Cookies, id.User)
	o.Log.Info("signed in", "user", id.User, "allowed_as", why, "client_ip", ip)
	http.Redirect(w, r, next, http.StatusSeeOther)
}

// oidcIdentity is what the provider says about a person.
type oidcIdentity struct {
	User            string
	Groups          []string
	HaveGroups      bool // the groups claim was present, even if empty
	EmailUnverified bool // the user name is an email address the provider says is unverified
}

func (o *OIDC) identify(ctx context.Context, code string, st oidcState) (oidcIdentity, error) {
	var id oidcIdentity
	oc, verifier, err := o.discover(ctx)
	if err != nil {
		return id, err
	}
	ctx = o.ctx(ctx)
	tok, err := oc.Exchange(ctx, code, oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return id, fmt.Errorf("exchanging the code: %w", err)
	}
	rawID, _ := tok.Extra("id_token").(string)
	if rawID == "" {
		return id, errors.New("the token response has no id_token")
	}
	idt, err := verifier.Verify(ctx, rawID)
	if err != nil {
		return id, fmt.Errorf("verifying the ID token: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(st.Nonce)) != 1 {
		return id, errors.New("the ID token's nonce does not match")
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return id, fmt.Errorf("reading the ID token: %w", err)
	}
	userFrom := claims
	var haveUser bool
	id.User, haveUser = stringClaim(claims, o.Config.UsernameClaim)
	id.Groups, id.HaveGroups = listClaim(claims, o.Config.GroupsClaim)
	if !haveUser || !id.HaveGroups {
		// Many providers keep profile and group claims out of the ID token.
		o.mu.Lock()
		p := o.provider
		o.mu.Unlock()
		ui, err := p.UserInfo(ctx, oauth2.StaticTokenSource(tok))
		var uc map[string]any
		switch {
		case err != nil:
			o.Log.Debug("userinfo request failed", "error", err.Error())
		case ui.Subject != idt.Subject:
			return id, errors.New("userinfo is about another subject than the ID token")
		case ui.Claims(&uc) == nil:
			if !haveUser {
				id.User, haveUser = stringClaim(uc, o.Config.UsernameClaim)
				userFrom = uc
			}
			if !id.HaveGroups {
				id.Groups, id.HaveGroups = listClaim(uc, o.Config.GroupsClaim)
			}
		}
	}
	if !haveUser {
		return id, fmt.Errorf("neither the ID token nor userinfo has a %q claim (IPVALET_DASHBOARD_OIDC_USERNAME_CLAIM)",
			o.Config.UsernameClaim)
	}
	if o.Config.UsernameClaim == "email" {
		if v, ok := userFrom["email_verified"].(bool); ok && !v {
			id.EmailUnverified = true
		}
	}
	return id, nil
}

// logout ends the session, then leads to the provider's sign-out page when
// one is set, or to the dashboard's signed-out page.
func (o *OIDC) logout(w http.ResponseWriter, r *http.Request) {
	if c := sessionCookie(r); c != nil {
		if name, ok := o.Sessions.Get(c.Value); ok {
			o.Log.Info("signed out", "user", name, "client_ip", ClientIPFrom(r.Context()).String())
		}
		o.Sessions.Delete(c.Value)
	}
	clearSessionCookie(w, r)
	if o.Config.LogoutURL != nil {
		http.Redirect(w, r, o.Config.LogoutURL.String(), http.StatusSeeOther)
		return
	}
	http.Redirect(w, r, "/signed-out", http.StatusSeeOther)
}

// claim finds name in claims; a dotted name such as realm_access.roles
// reaches into nested objects when no claim has the whole name.
func claim(claims map[string]any, name string) (any, bool) {
	if v, ok := claims[name]; ok {
		return v, true
	}
	cur := any(claims)
	for _, part := range strings.Split(name, ".") {
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		if cur, ok = m[part]; !ok {
			return nil, false
		}
	}
	return cur, true
}

func stringClaim(claims map[string]any, name string) (string, bool) {
	v, ok := claim(claims, name)
	if !ok {
		return "", false
	}
	switch s := v.(type) {
	case string:
		return s, s != ""
	case float64:
		return fmt.Sprint(s), true
	}
	return "", false
}

// listClaim reads a list of strings, or a single string, as groups.
func listClaim(claims map[string]any, name string) ([]string, bool) {
	v, ok := claim(claims, name)
	if !ok {
		return nil, false
	}
	switch l := v.(type) {
	case []any:
		var out []string
		for _, x := range l {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out, true
	case string:
		if l == "" {
			return nil, true
		}
		return []string{l}, true
	}
	return nil, false
}

func random() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b) // never fails; see crypto/rand.Read
	return base64.RawURLEncoding.EncodeToString(b)
}
