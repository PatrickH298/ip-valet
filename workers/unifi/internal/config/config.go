// Package config reads the UniFi worker's configuration from environment
// variables. There is no configuration file.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/PatrickH298/ip-valet/workers/unifi/internal/rulefile"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/rules"
	"github.com/PatrickH298/ip-valet/workers/unifi/internal/tlsclient"
)

// Config is the validated configuration.
type Config struct {
	APIURL *url.URL         // the ip-valet API server
	APIKey string           // the worker key
	APITLS tlsclient.Config // client certificate and CA for the API connection (mutual TLS)

	ControllerURL *url.URL // the UniFi Network integration API
	ControllerKey string
	Site          string // site id or name
	VerifyTLS     bool

	Rules       []rules.Rule
	RulesFile   string // the rules file read besides the rule variables, if any
	CreateLists bool
	Floor       rules.Floor

	SyncInterval time.Duration
	Timeout      time.Duration
	DataDir      string // "" keeps desired state in memory only
	HealthAddr   string // where /healthz is served; "" serves none
	Instance     string
	LogLevel     slog.Level
}

// DefaultHealthAddr is where the health endpoint listens by default: on
// loopback, for the container's own healthcheck.
const DefaultHealthAddr = "127.0.0.1:8093"

// RulePrefix starts the name of every rule variable.
const RulePrefix = "IPVALET_UNIFI_RULE_"

// RulesFileVar names the rules file, read besides the rule variables.
const RulesFileVar = "IPVALET_UNIFI_RULES_FILE"

// Getenv looks up an environment variable; os.LookupEnv in production.
type Getenv func(string) (string, bool)

// ReadFile reads a file; os.ReadFile in production.
type ReadFile func(string) ([]byte, error)

// Environ lists NAME=value pairs; os.Environ in production.
type Environ func() []string

// FromEnvironment loads the configuration from the process environment.
func FromEnvironment() (Config, error) {
	return Load(os.LookupEnv, os.ReadFile, os.Environ, os.Hostname)
}

var keyPattern = regexp.MustCompile(`^ipv_[a-z2-7]{16}_[a-z2-7]{52}$`)

type loader struct {
	get  Getenv
	read ReadFile
	errs []error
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

// secret returns NAME, or the contents of the file NAME_FILE names.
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

func (l *loader) url(name string, required bool) *url.URL {
	raw := strings.TrimSpace(l.raw(name, ""))
	if raw == "" {
		if required {
			l.fail(name, "required")
		}
		return nil
	}
	u, err := url.Parse(strings.TrimSuffix(raw, "/"))
	switch {
	case err != nil:
		l.fail(name, "%v", err)
	case u.Scheme != "http" && u.Scheme != "https":
		l.fail(name, "must be an http or https URL")
	case u.Host == "":
		l.fail(name, "must name a host")
	case u.User != nil || u.RawQuery != "" || u.Fragment != "":
		l.fail(name, "must not carry credentials, a query or a fragment")
	default:
		return u
	}
	return nil
}

func (l *loader) duration(name, def string, min time.Duration) time.Duration {
	d, err := time.ParseDuration(strings.TrimSpace(l.raw(name, def)))
	switch {
	case err != nil:
		l.fail(name, "invalid duration (for example 30s, 5m)")
	case d < min:
		l.fail(name, "must be at least %s", min)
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

func (l *loader) boolean(name, def string) bool {
	b, err := strconv.ParseBool(strings.TrimSpace(l.raw(name, def)))
	if err != nil {
		l.fail(name, "must be true or false")
	}
	return b
}

// Load builds a Config.
func Load(getenv Getenv, read ReadFile, environ Environ, hostname func() (string, error)) (Config, error) {
	l := &loader{get: getenv, read: read}
	var c Config

	c.APIURL = l.url("IPVALET_UNIFI_API_URL", true)
	if k, ok := l.secret("IPVALET_UNIFI_API_KEY"); ok {
		c.APIKey = strings.TrimSpace(k)
		if !keyPattern.MatchString(c.APIKey) {
			l.fail("IPVALET_UNIFI_API_KEY", "must be an ip-valet worker key (ipv_<16 base32>_<52 base32>)")
		}
	} else if _, viaFile := l.get("IPVALET_UNIFI_API_KEY_FILE"); !viaFile {
		l.fail("IPVALET_UNIFI_API_KEY", "required (the worker key from the ip-valet API)")
	}

	c.ControllerURL = l.url("IPVALET_UNIFI_CONTROLLER_URL", true)
	if k, ok := l.secret("IPVALET_UNIFI_CONTROLLER_KEY"); ok {
		c.ControllerKey = strings.TrimSpace(k)
		if c.ControllerKey == "" {
			l.fail("IPVALET_UNIFI_CONTROLLER_KEY", "must not be empty")
		}
	} else if _, viaFile := l.get("IPVALET_UNIFI_CONTROLLER_KEY_FILE"); !viaFile {
		l.fail("IPVALET_UNIFI_CONTROLLER_KEY", "required (a UniFi Network API key)")
	}
	c.Site = strings.TrimSpace(l.raw("IPVALET_UNIFI_SITE", "Default"))
	if c.Site == "" {
		l.fail("IPVALET_UNIFI_SITE", "must not be empty")
	}
	c.VerifyTLS = l.boolean("IPVALET_UNIFI_VERIFY_TLS", "true")
	if !c.VerifyTLS && c.ControllerURL != nil && strings.EqualFold(c.ControllerURL.Hostname(), "api.ui.com") {
		l.fail("IPVALET_UNIFI_VERIFY_TLS", "must be true for the cloud connector (api.ui.com)")
	}

	c.Rules, c.RulesFile = l.loadRules(environ)
	c.CreateLists = l.boolean("IPVALET_UNIFI_CREATE_LISTS", "true")
	c.Floor.MinV4 = l.intRange("IPVALET_UNIFI_MIN_PREFIX_V4", "24", 0, 32)
	c.Floor.MinV6 = l.intRange("IPVALET_UNIFI_MIN_PREFIX_V6", "48", 0, 128)

	c.SyncInterval = l.duration("IPVALET_UNIFI_SYNC_INTERVAL", "1m", 5*time.Second)
	c.Timeout = l.duration("IPVALET_UNIFI_TIMEOUT", "15s", time.Second)
	c.APITLS = tlsclient.Config{Cert: l.pemSource("IPVALET_UNIFI_API_CLIENT_CERT"), Key: l.pemSource("IPVALET_UNIFI_API_CLIENT_KEY"),
		CA: l.pemSource("IPVALET_UNIFI_API_CA")}
	if c.APITLS.CA.Set() {
		if _, err := (tlsclient.Config{CA: c.APITLS.CA}).Check(); err != nil {
			l.fail("IPVALET_UNIFI_API_CA", "%v", err)
		}
	}
	if _, err := (tlsclient.Config{Cert: c.APITLS.Cert, Key: c.APITLS.Key}).Check(); err != nil {
		l.fail("IPVALET_UNIFI_API_CLIENT_CERT", "%v", err)
	}
	if c.APITLS.Enabled() && c.APIURL != nil && c.APIURL.Scheme != "https" {
		l.fail("IPVALET_UNIFI_API_URL", "must be an https URL when a client certificate or CA is set for it")
	}
	c.DataDir = l.raw("IPVALET_UNIFI_DATA_DIR", "/data")
	c.HealthAddr = strings.TrimSpace(l.raw("IPVALET_UNIFI_HEALTH_ADDR", DefaultHealthAddr))
	if c.HealthAddr != "" {
		if _, _, err := net.SplitHostPort(c.HealthAddr); err != nil {
			l.fail("IPVALET_UNIFI_HEALTH_ADDR", "must be host:port or :port, or empty for no health endpoint")
		}
	}
	c.Instance = strings.TrimSpace(l.raw("IPVALET_UNIFI_INSTANCE", ""))
	if c.Instance == "" {
		if h, err := hostname(); err == nil && h != "" {
			c.Instance = h
		} else {
			c.Instance = "unifi"
		}
	}
	if len(c.Instance) > 128 {
		l.fail("IPVALET_UNIFI_INSTANCE", "must be at most 128 characters")
	}

	switch lv := strings.ToLower(l.raw("IPVALET_UNIFI_LOG_LEVEL", "info")); lv {
	case "debug":
		c.LogLevel = slog.LevelDebug
	case "info":
		c.LogLevel = slog.LevelInfo
	case "warn":
		c.LogLevel = slog.LevelWarn
	case "error":
		c.LogLevel = slog.LevelError
	default:
		l.fail("IPVALET_UNIFI_LOG_LEVEL", "must be debug, info, warn or error")
	}
	if len(l.errs) > 0 {
		return Config{}, errors.Join(l.errs...)
	}
	return c, nil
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

// loadRules reads the rules: one per IPVALET_UNIFI_RULE_<NAME> variable, and
// each in the rules file. Names are unique regardless of case; the rules come
// back sorted by name.
func (l *loader) loadRules(environ Environ) ([]rules.Rule, string) {
	type def struct {
		name, pairs string
		where       string // the variable, or the file and line
		inFile      bool
	}
	var defs []def
	var vars []string
	for _, kv := range environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(name, RulePrefix) && len(name) > len(RulePrefix) {
			vars = append(vars, name)
		}
	}
	sort.Strings(vars)
	for _, name := range vars {
		v, _ := l.get(name)
		defs = append(defs, def{name: strings.TrimPrefix(name, RulePrefix), pairs: v, where: name})
	}
	path := strings.TrimSpace(l.raw(RulesFileVar, ""))
	fileFailed := false
	if path != "" {
		if data, err := l.read(path); err != nil {
			l.fail(RulesFileVar, "%v", err)
			fileFailed = true
		} else if fdefs, err := rulefile.Parse(data); err != nil {
			l.fail(RulesFileVar, "%s: %v", path, err)
			fileFailed = true
		} else {
			for _, d := range fdefs {
				defs = append(defs, def{name: d.Name, pairs: d.Pairs, where: fmt.Sprintf("%s line %d", path, d.Line), inFile: true})
			}
		}
	}
	// fail reports a problem with d under the variable that holds it.
	fail := func(d def, format string, args ...any) {
		if d.inFile {
			l.fail(RulesFileVar, "%s (rule %s): %s", d.where, d.name, fmt.Sprintf(format, args...))
			return
		}
		l.fail(d.where, format, args...)
	}
	seen := map[string]string{}
	var out []rules.Rule
	for _, d := range defs {
		key := strings.ToUpper(d.name)
		if prev, dup := seen[key]; dup {
			fail(d, "has the same name as the rule in %s (rule names are unique regardless of case)", prev)
			continue
		}
		seen[key] = d.where
		r, err := rules.Parse(d.name, d.pairs)
		if err != nil {
			fail(d, "%v", err)
			continue
		}
		r.Source = d.where
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool { return strings.ToUpper(out[i].Name) < strings.ToUpper(out[j].Name) })
	if len(defs) == 0 && !fileFailed {
		l.fail(RulePrefix+"<NAME>", "at least one rule is required, in a variable or in %s (for example %s)",
			RulesFileVar, "realm=office ipv4_list=ip-valet-v4 ipv6_list=ip-valet-v6")
	}
	return out, path
}
