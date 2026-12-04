// Package config reads the dashboard configuration from environment
// variables. There is no configuration file.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/PatrickH298/ip-valet/dashboard/internal/auth"
	"github.com/PatrickH298/ip-valet/dashboard/internal/tlsclient"
)

// Config is the validated dashboard configuration.
type Config struct {
	ListenAddr string

	APIURL     *url.URL         // the API server, without a trailing slash
	APIKey     string           // the admin key the dashboard uses
	APITLS     tlsclient.Config // client certificate and CA for the API connection (mutual TLS)
	APITimeout time.Duration

	PublicURL *url.URL        // where browsers reach the dashboard, without a trailing slash; required with OIDC
	OIDC      auth.OIDCConfig // sign-in with OpenID Connect, instead of the local login, when its issuer is set

	DataDir     string          // holds the local login
	Cookies     auth.CookieMode // IPVALET_DASHBOARD_SECURE_COOKIES
	SessionIdle time.Duration
	SessionMax  time.Duration

	LoginFailuresPerMinute int            // per client network; 0 = off
	TrustedProxies         []netip.Prefix // peers whose X-Forwarded-For is believed

	Location        *time.Location
	ShutdownTimeout time.Duration
	LogLevel        slog.Level

	Warnings []string // settings that have no effect, logged at start
}

// Getenv looks up an environment variable; os.LookupEnv in production.
type Getenv func(string) (string, bool)

// ReadFile reads a file; os.ReadFile in production.
type ReadFile func(string) ([]byte, error)

// FromEnvironment loads the configuration from the process environment.
func FromEnvironment() (Config, error) {
	return Load(os.LookupEnv, os.ReadFile)
}

var keyPattern = regexp.MustCompile(`^ipv_[a-z2-7]{16}_[a-z2-7]{52}$`)

type loader struct {
	get      Getenv
	read     ReadFile
	errs     []error
	warnings []string
}

func (l *loader) fail(name, format string, args ...any) {
	l.errs = append(l.errs, fmt.Errorf("%s: %s", name, fmt.Sprintf(format, args...)))
}

func (l *loader) raw(name, def string) string {
	if v, ok := l.get(name); ok {
		return v
	}
	return def
}

// secret returns a secret variable from NAME or NAME_FILE (one trailing newline trimmed).
func (l *loader) secret(name string) (string, bool) {
	v, okV := l.get(name)
	f, okF := l.get(name + "_FILE")
	switch {
	case okV && okF:
		l.fail(name, "set either %s or %s_FILE, not both", name, name)
		return "", false
	case okF:
		b, err := l.read(f)
		if err != nil {
			l.fail(name+"_FILE", "cannot read file: %v", err)
			return "", false
		}
		s := strings.TrimSuffix(string(b), "\n")
		return strings.TrimSuffix(s, "\r"), true
	case okV:
		return v, true
	}
	return "", false
}

func (l *loader) positiveDuration(name, def string) time.Duration {
	d, err := ParseDuration(l.raw(name, def))
	switch {
	case err != nil:
		l.fail(name, "%v", err)
	case d <= 0:
		l.fail(name, "must be greater than zero")
	}
	return d
}

func (l *loader) intRange(name, def string, lo, hi int) int {
	n, err := strconv.Atoi(strings.TrimSpace(l.raw(name, def)))
	if err != nil || n < lo || n > hi {
		l.fail(name, "must be an integer between %d and %d", lo, hi)
		return 0
	}
	return n
}

// Load builds a Config from getenv, reading _FILE variants with read.
func Load(getenv Getenv, read ReadFile) (Config, error) {
	l := &loader{get: getenv, read: read}
	var c Config

	c.ListenAddr = l.raw("IPVALET_DASHBOARD_LISTEN_ADDR", ":8090")
	if c.ListenAddr == "" {
		l.fail("IPVALET_DASHBOARD_LISTEN_ADDR", "must not be empty")
	}

	switch raw := strings.TrimSpace(l.raw("IPVALET_DASHBOARD_API_URL", "")); {
	case raw == "":
		l.fail("IPVALET_DASHBOARD_API_URL", "required (the API server's address, for example http://api:8080)")
	default:
		u, err := url.Parse(strings.TrimSuffix(raw, "/"))
		switch {
		case err != nil:
			l.fail("IPVALET_DASHBOARD_API_URL", "%v", err)
		case u.Scheme != "http" && u.Scheme != "https":
			l.fail("IPVALET_DASHBOARD_API_URL", "must be an http or https URL")
		case u.Host == "":
			l.fail("IPVALET_DASHBOARD_API_URL", "must name a host")
		case u.User != nil || u.RawQuery != "" || u.Fragment != "":
			l.fail("IPVALET_DASHBOARD_API_URL", "must not carry credentials, a query or a fragment")
		default:
			c.APIURL = u
		}
	}
	if k, ok := l.secret("IPVALET_DASHBOARD_API_KEY"); ok {
		k = strings.TrimSpace(k)
		if !keyPattern.MatchString(k) {
			l.fail("IPVALET_DASHBOARD_API_KEY", "must be an ip-valet key (ipv_<16 base32>_<52 base32>)")
		}
		c.APIKey = k
	} else if _, viaFile := l.get("IPVALET_DASHBOARD_API_KEY_FILE"); !viaFile {
		// (An unreadable _FILE has already been reported.)
		l.fail("IPVALET_DASHBOARD_API_KEY", "required (an admin key; IPVALET_DASHBOARD_API_KEY_FILE is preferred)")
	}
	c.APITimeout = l.positiveDuration("IPVALET_DASHBOARD_API_TIMEOUT", "10s")
	c.APITLS = tlsclient.Config{Cert: l.pemSource("IPVALET_DASHBOARD_API_CLIENT_CERT"), Key: l.pemSource("IPVALET_DASHBOARD_API_CLIENT_KEY"),
		CA: l.pemSource("IPVALET_DASHBOARD_API_CA")}
	if c.APITLS.CA.Set() {
		if _, err := (tlsclient.Config{CA: c.APITLS.CA}).Check(); err != nil {
			l.fail("IPVALET_DASHBOARD_API_CA", "%v", err)
		}
	}
	if _, err := (tlsclient.Config{Cert: c.APITLS.Cert, Key: c.APITLS.Key}).Check(); err != nil {
		l.fail("IPVALET_DASHBOARD_API_CLIENT_CERT", "%v", err)
	}
	if c.APITLS.Enabled() && c.APIURL != nil && c.APIURL.Scheme != "https" {
		l.fail("IPVALET_DASHBOARD_API_URL", "must be an https URL when a client certificate or CA is set for it")
	}

	c.DataDir = DataDir(getenv)
	if c.DataDir == "" {
		l.fail("IPVALET_DASHBOARD_DATA_DIR", "must not be empty")
	}
	switch v := auth.CookieMode(strings.ToLower(strings.TrimSpace(l.raw("IPVALET_DASHBOARD_SECURE_COOKIES", "auto")))); v {
	case auth.CookiesAuto, auth.CookiesSecure, auth.CookiesPlain:
		c.Cookies = v
	default:
		l.fail("IPVALET_DASHBOARD_SECURE_COOKIES", "must be auto, true or false")
	}
	if raw := strings.TrimSpace(l.raw("IPVALET_DASHBOARD_PUBLIC_URL", "")); raw != "" {
		c.PublicURL = l.httpURL("IPVALET_DASHBOARD_PUBLIC_URL", raw, false)
	}
	l.loadOIDC(&c)
	c.SessionIdle = l.positiveDuration("IPVALET_DASHBOARD_SESSION_IDLE", "30m")
	c.SessionMax = l.positiveDuration("IPVALET_DASHBOARD_SESSION_MAX", "12h")
	if c.SessionIdle > c.SessionMax && c.SessionMax > 0 {
		l.fail("IPVALET_DASHBOARD_SESSION_IDLE", "must not be longer than IPVALET_DASHBOARD_SESSION_MAX")
	}

	c.LoginFailuresPerMinute = l.intRange("IPVALET_DASHBOARD_LOGIN_FAILURES_PER_MINUTE", "10", 0, 100000)
	if tp, err := ParseTrustedProxies(l.raw("IPVALET_DASHBOARD_TRUSTED_PROXIES", "")); err != nil {
		l.fail("IPVALET_DASHBOARD_TRUSTED_PROXIES", "%v", err)
	} else {
		c.TrustedProxies = tp
	}

	loc, err := time.LoadLocation(l.raw("IPVALET_DASHBOARD_TIMEZONE", "UTC"))
	if err != nil {
		l.fail("IPVALET_DASHBOARD_TIMEZONE", "unknown time zone")
	}
	c.Location = loc
	c.ShutdownTimeout = l.positiveDuration("IPVALET_DASHBOARD_SHUTDOWN_TIMEOUT", "15s")

	switch lv := strings.ToLower(l.raw("IPVALET_DASHBOARD_LOG_LEVEL", "info")); lv {
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "info":
		c.LogLevel = slog.LevelInfo
	case "warn":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		l.fail("IPVALET_DASHBOARD_LOG_LEVEL", "must be debug, info, warn or error")
	}
	if len(l.errs) > 0 {
		return Config{}, errors.Join(l.errs...)
	}
	c.Warnings = l.warnings
	return c, nil
}

// oidcSettings are the OpenID Connect settings other than the issuer.
var oidcSettings = []string{
	"IPVALET_DASHBOARD_OIDC_CLIENT_ID", "IPVALET_DASHBOARD_OIDC_CLIENT_SECRET", "IPVALET_DASHBOARD_OIDC_CLIENT_SECRET_FILE",
	"IPVALET_DASHBOARD_OIDC_SCOPES", "IPVALET_DASHBOARD_OIDC_USERNAME_CLAIM", "IPVALET_DASHBOARD_OIDC_GROUPS_CLAIM",
	"IPVALET_DASHBOARD_OIDC_ALLOWED_USERS", "IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS", "IPVALET_DASHBOARD_OIDC_LOGOUT_URL",
}

// loadOIDC reads the OpenID Connect settings. The issuer turns sign-in with
// OpenID Connect on; without it, the other settings are ignored with a
// warning, so that unsetting the issuer alone brings back the local login.
func (l *loader) loadOIDC(c *Config) {
	o := &c.OIDC
	issuer := strings.TrimSpace(l.raw("IPVALET_DASHBOARD_OIDC_ISSUER", ""))
	if issuer == "" {
		var set []string
		for _, name := range oidcSettings {
			if v, ok := l.get(name); ok && strings.TrimSpace(v) != "" {
				set = append(set, name)
			}
		}
		if len(set) > 0 {
			l.warnings = append(l.warnings, strings.Join(set, ", ")+" ignored: IPVALET_DASHBOARD_OIDC_ISSUER is not set, "+
				"so the dashboard uses its own login")
		}
		return
	}
	if l.httpURL("IPVALET_DASHBOARD_OIDC_ISSUER", issuer, true) != nil {
		// The issuer must match the provider's exactly, trailing slash included.
		o.Issuer = issuer
	}
	if strings.TrimSpace(l.raw("IPVALET_DASHBOARD_PUBLIC_URL", "")) == "" { // (an invalid one is reported already)
		l.fail("IPVALET_DASHBOARD_PUBLIC_URL", "required with OpenID Connect: where people open the dashboard, for example "+
			"https://ipvalet.example.com (the provider sends them back to it at %s)", auth.CallbackPath)
	}
	o.ClientID = strings.TrimSpace(l.raw("IPVALET_DASHBOARD_OIDC_CLIENT_ID", ""))
	if o.ClientID == "" {
		l.fail("IPVALET_DASHBOARD_OIDC_CLIENT_ID", "required with OpenID Connect (the client id registered at the provider)")
	}
	o.ClientSecret, _ = l.secret("IPVALET_DASHBOARD_OIDC_CLIENT_SECRET")
	o.ClientSecret = strings.TrimSpace(o.ClientSecret)
	o.Scopes = strings.Fields(strings.ReplaceAll(l.raw("IPVALET_DASHBOARD_OIDC_SCOPES", "openid profile email"), ",", " "))
	if !slices.Contains(o.Scopes, "openid") {
		l.fail("IPVALET_DASHBOARD_OIDC_SCOPES", "must include openid")
	}
	o.UsernameClaim = strings.TrimSpace(l.raw("IPVALET_DASHBOARD_OIDC_USERNAME_CLAIM", "preferred_username"))
	if o.UsernameClaim == "" {
		l.fail("IPVALET_DASHBOARD_OIDC_USERNAME_CLAIM", "must not be empty")
	}
	o.GroupsClaim = strings.TrimSpace(l.raw("IPVALET_DASHBOARD_OIDC_GROUPS_CLAIM", "groups"))
	if o.GroupsClaim == "" {
		l.fail("IPVALET_DASHBOARD_OIDC_GROUPS_CLAIM", "must not be empty")
	}
	o.AllowedUsers = list(l.raw("IPVALET_DASHBOARD_OIDC_ALLOWED_USERS", ""))
	for _, u := range o.AllowedUsers {
		if err := auth.ValidName(u); err != nil {
			l.fail("IPVALET_DASHBOARD_OIDC_ALLOWED_USERS", "%q: a user name %v", u, err)
		}
	}
	o.AllowedGroups = list(l.raw("IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS", ""))
	if len(o.AllowedUsers) == 0 && len(o.AllowedGroups) == 0 {
		l.fail("IPVALET_DASHBOARD_OIDC_ALLOWED_GROUPS", "set it, IPVALET_DASHBOARD_OIDC_ALLOWED_USERS or both: "+
			"only the groups and users they name may sign in")
	}
	if raw := strings.TrimSpace(l.raw("IPVALET_DASHBOARD_OIDC_LOGOUT_URL", "")); raw != "" {
		if l.httpURL("IPVALET_DASHBOARD_OIDC_LOGOUT_URL", raw, true) != nil {
			// As written: authentik's end-session URL needs its trailing slash.
			o.LogoutURL, _ = url.Parse(raw)
		}
	}
}

// list splits a comma-separated setting, trimming spaces around each item
// and dropping empty ones. Items may contain spaces ("Network Admins").
func list(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" && !slices.Contains(out, f) {
			out = append(out, f)
		}
	}
	return out
}

// httpURL parses an absolute http or https URL without credentials, query
// or fragment, and without a trailing slash.
func (l *loader) httpURL(name, raw string, pathAllowed bool) *url.URL {
	u, err := url.Parse(strings.TrimSuffix(strings.TrimSpace(raw), "/"))
	switch {
	case err != nil:
		l.fail(name, "%v", err)
	case u.Scheme != "http" && u.Scheme != "https":
		l.fail(name, "must be an http or https URL")
	case u.Host == "":
		l.fail(name, "must name a host")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		l.fail(name, "must not carry credentials, a query or a fragment")
	case !pathAllowed && u.Path != "":
		l.fail(name, "must not have a path (the dashboard is served from /)")
	default:
		return u
	}
	return nil
}

// DataDir is the data directory, IPVALET_DASHBOARD_DATA_DIR (default /data).
func DataDir(getenv Getenv) string {
	if v, ok := getenv("IPVALET_DASHBOARD_DATA_DIR"); ok {
		return v
	}
	return "/data"
}

// AllNetworks trusts every peer.
var AllNetworks = []netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("::/0")}

// ParseTrustedProxies reads a trusted-proxy setting: unset, empty or "*"
// trusts every peer's X-Forwarded-For (the default); "none" trusts none, so
// the connection's peer is always the client; otherwise a comma-separated
// list of IP addresses and CIDR prefixes.
func ParseTrustedProxies(s string) ([]netip.Prefix, error) {
	switch s = strings.TrimSpace(s); strings.ToLower(s) {
	case "", "*":
		return AllNetworks, nil
	case "none":
		return nil, nil
	}
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := ParseNet(f)
		if err != nil {
			return nil, fmt.Errorf("%q is not an IP address or CIDR prefix (or use * or none)", f)
		}
		out = append(out, p)
	}
	return out, nil
}

// ParseNet parses an IP address (as a single-address prefix) or a CIDR prefix.
func ParseNet(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		if p.Addr().Is4In6() {
			p = netip.PrefixFrom(p.Addr().Unmap(), max(p.Bits()-96, 0))
		}
		return p.Masked(), nil
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap().WithZone("")
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// ParseDuration parses Go duration syntax plus a "d" suffix for whole days ("30d").
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if days, ok := strings.CutSuffix(s, "d"); ok {
		n, err := strconv.ParseInt(days, 10, 64)
		if err != nil || n < 0 || n > 106751 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return d, nil
}

// pemSource reads a PEM value from NAME, or from the file NAME_FILE, whose
// path is kept so that a renewed file can be reloaded. A value written with
// \n escapes on one line is accepted too.
func (l *loader) pemSource(name string) tlsclient.Source {
	v, okV := l.get(name)
	f, okF := l.get(name + "_FILE")
	switch {
	case okV && okF:
		l.fail(name, "set either %s or %s_FILE, not both", name, name)
	case okF && strings.TrimSpace(f) != "":
		b, err := l.read(f)
		if err != nil {
			l.fail(name+"_FILE", "cannot read file: %v", err)
			return tlsclient.Source{}
		}
		return tlsclient.Source{Path: f, PEM: b}
	case okV && strings.TrimSpace(v) != "":
		if !strings.Contains(v, "\n") {
			v = strings.ReplaceAll(v, `\n`, "\n")
		}
		return tlsclient.Source{PEM: []byte(v)}
	}
	return tlsclient.Source{}
}
