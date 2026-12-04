package auth

import (
	"context"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// CookieMode says when cookies are marked Secure.
type CookieMode string

const (
	// CookiesAuto marks cookies Secure when the request came over HTTPS:
	// TLS to the dashboard itself, X-Forwarded-Proto https from a trusted
	// proxy, or a page whose Origin is https.
	CookiesAuto CookieMode = "auto"
	// CookiesSecure always marks cookies Secure; browsers then keep them
	// only over HTTPS and on localhost.
	CookiesSecure CookieMode = "true"
	// CookiesPlain never marks cookies Secure.
	CookiesPlain CookieMode = "false"
)

type httpsKey struct{}

// WithHTTPS records in ctx whether the request came over HTTPS.
func WithHTTPS(ctx context.Context, https bool) context.Context {
	return context.WithValue(ctx, httpsKey{}, https)
}

// RequestIsHTTPS reports whether r came over HTTPS: TLS to this server,
// X-Forwarded-Proto https from a trusted peer, or an https Origin (which
// browsers send on every form post, and which a page cannot forge).
func RequestIsHTTPS(r *http.Request, trusted []netip.Prefix) bool {
	if r.TLS != nil {
		return true
	}
	if o, err := url.Parse(r.Header.Get("Origin")); err == nil && o.Scheme == "https" {
		return true
	}
	proto, _, _ := strings.Cut(r.Header.Get("X-Forwarded-Proto"), ",")
	if !strings.EqualFold(strings.TrimSpace(proto), "https") {
		return false
	}
	peer, err := netip.ParseAddrPort(r.RemoteAddr)
	return err == nil && isTrusted(peer.Addr().Unmap(), trusted)
}

// Secure reports whether cookies set in answer to r are marked Secure.
func (m CookieMode) Secure(r *http.Request) bool {
	switch m {
	case CookiesSecure:
		return true
	case CookiesPlain:
		return false
	}
	if v, ok := r.Context().Value(httpsKey{}).(bool); ok {
		return v
	}
	return RequestIsHTTPS(r, nil)
}

// Session cookie names. A Secure cookie takes the __Host- prefix, which
// browsers accept only from a secure origin, for the whole host and path /.
const (
	secureSessionCookie = "__Host-ipvalet-session"
	plainSessionCookie  = "ipvalet-session"
)

func sessionCookieName(secure bool) string {
	if secure {
		return secureSessionCookie
	}
	return plainSessionCookie
}

// sessionCookie returns the session cookie r carries, of either name.
func sessionCookie(r *http.Request) *http.Cookie {
	for _, name := range []string{secureSessionCookie, plainSessionCookie} {
		if c, err := r.Cookie(name); err == nil && c.Value != "" {
			return c
		}
	}
	return nil
}

// startSession starts a session for name and sets its cookie. Any session
// the request already carried is ended first, so a new id is issued at
// every sign-in and a cookie planted beforehand is worthless.
func startSession(w http.ResponseWriter, r *http.Request, sessions *Sessions, mode CookieMode, name string) {
	if old := sessionCookie(r); old != nil {
		sessions.Delete(old.Value)
	}
	secure := mode.Secure(r)
	http.SetCookie(w, &http.Cookie{Name: sessionCookieName(secure), Value: sessions.Create(name), Path: "/",
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteLaxMode})
}

// clearSessionCookie removes the session cookie, under either name.
func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	for _, c := range r.Cookies() {
		if c.Name == secureSessionCookie || c.Name == plainSessionCookie {
			http.SetCookie(w, &http.Cookie{Name: c.Name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true,
				Secure: c.Name == secureSessionCookie, SameSite: http.SameSiteLaxMode})
		}
	}
}
