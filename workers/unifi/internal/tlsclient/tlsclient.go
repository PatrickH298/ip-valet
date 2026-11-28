// Package tlsclient builds the TLS settings for connecting to the ip-valet
// API, typically through a reverse proxy that requires client certificates
// (mutual TLS): a client certificate and key to present, and the CA
// certificates that sign the server's certificate when the system's do not.
// A certificate and key read from files are reloaded when the files change,
// so short-lived certificates can be renewed without a restart.
//
// The same package is copied into each component that calls the API.
package tlsclient

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"sync"
	"time"
)

// Source is a PEM value, given inline or read from a file.
type Source struct {
	Path string // the file it was read from; "" when given inline
	PEM  []byte
}

// Set reports whether the value was given.
func (s Source) Set() bool { return len(s.PEM) > 0 || s.Path != "" }

// Config is how a component reaches the API over TLS.
type Config struct {
	Cert Source // client certificate (with any intermediates); set with Key
	Key  Source // its private key
	CA   Source // CA certificates that sign the server's certificate; unset = the system's
}

// Enabled reports whether anything is configured.
func (c Config) Enabled() bool { return c.Cert.Set() || c.Key.Set() || c.CA.Set() }

// ClientCert reports whether a client certificate is configured.
func (c Config) ClientCert() bool { return c.Cert.Set() }

// Check validates the configuration and returns the client certificate's
// leaf, or nil when there is none.
func (c Config) Check() (*x509.Certificate, error) {
	if c.Cert.Set() != c.Key.Set() {
		return nil, errors.New("set both the client certificate and its key, or neither")
	}
	if c.CA.Set() {
		if _, err := pool(c.CA.PEM); err != nil {
			return nil, err
		}
	}
	if !c.Cert.Set() {
		return nil, nil
	}
	pair, err := tls.X509KeyPair(c.Cert.PEM, c.Key.PEM)
	if err != nil {
		return nil, fmt.Errorf("client certificate and key: %w", err)
	}
	return pair.Leaf, nil
}

func pool(pem []byte) (*x509.CertPool, error) {
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(pem) {
		return nil, errors.New("CA: no PEM certificates found")
	}
	return p, nil
}

// ReloadInterval is how often files are checked for a renewed certificate.
var ReloadInterval = time.Minute

// TLS returns the TLS configuration for the API connection, or nil when
// none is configured. onReload, when not nil, is called after each attempt
// to load a renewed certificate from its files: with the new leaf, or with
// the error (the previous certificate stays in use).
func (c Config) TLS(onReload func(*x509.Certificate, error)) (*tls.Config, error) {
	if !c.Enabled() {
		return nil, nil
	}
	if _, err := c.Check(); err != nil {
		return nil, err
	}
	conf := &tls.Config{MinVersion: tls.VersionTLS12}
	if c.CA.Set() {
		p, err := pool(c.CA.PEM)
		if err != nil {
			return nil, err
		}
		conf.RootCAs = p
	}
	if c.Cert.Set() {
		kp, err := newKeyPair(c, onReload)
		if err != nil {
			return nil, err
		}
		conf.GetClientCertificate = kp.get
	}
	return conf, nil
}

// keyPair holds the client certificate, reloading it from its files when
// they change.
type keyPair struct {
	certPath, keyPath string
	onReload          func(*x509.Certificate, error)

	mu               sync.Mutex
	cert             *tls.Certificate
	certMod, keyMod  time.Time
	lastCheck        time.Time
	failedOnModTimes [2]time.Time // a pair that failed to load is not retried until it changes again
}

func newKeyPair(c Config, onReload func(*x509.Certificate, error)) (*keyPair, error) {
	pair, err := tls.X509KeyPair(c.Cert.PEM, c.Key.PEM)
	if err != nil {
		return nil, fmt.Errorf("client certificate and key: %w", err)
	}
	k := &keyPair{cert: &pair, onReload: onReload, lastCheck: time.Now()}
	if c.Cert.Path != "" && c.Key.Path != "" {
		k.certPath, k.keyPath = c.Cert.Path, c.Key.Path
		k.certMod, k.keyMod = modTime(k.certPath), modTime(k.keyPath)
	}
	return k, nil
}

func modTime(path string) time.Time {
	fi, err := os.Stat(path)
	if err != nil {
		return time.Time{}
	}
	return fi.ModTime()
}

// get implements tls.Config.GetClientCertificate.
func (k *keyPair) get(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.certPath != "" && time.Since(k.lastCheck) >= ReloadInterval {
		k.lastCheck = time.Now()
		k.reload()
	}
	return k.cert, nil
}

func (k *keyPair) reload() {
	cm, km := modTime(k.certPath), modTime(k.keyPath)
	if cm.Equal(k.certMod) && km.Equal(k.keyMod) {
		return
	}
	if cm.Equal(k.failedOnModTimes[0]) && km.Equal(k.failedOnModTimes[1]) {
		return
	}
	pair, err := tls.LoadX509KeyPair(k.certPath, k.keyPath)
	if err != nil {
		// Often a renewal caught halfway: the certificate is new and the
		// key is not yet. Keep the old pair and try again once they change.
		k.failedOnModTimes = [2]time.Time{cm, km}
		if k.onReload != nil {
			k.onReload(nil, err)
		}
		return
	}
	k.cert, k.certMod, k.keyMod = &pair, cm, km
	if k.onReload != nil {
		k.onReload(pair.Leaf, nil)
	}
}

// Describe summarises a client certificate for logs: its subject, issuer
// and expiry, and whether it expires within warn.
func Describe(leaf *x509.Certificate, warn time.Duration) (subject, issuer string, notAfter time.Time, soon bool) {
	return leaf.Subject.String(), leaf.Issuer.String(), leaf.NotAfter, time.Until(leaf.NotAfter) < warn
}

// ExpiryWarning is how close to its expiry a client certificate is logged
// as a warning.
const ExpiryWarning = 14 * 24 * time.Hour

// Build checks c and returns the TLS configuration for the API connection,
// or nil when none is configured. It logs the client certificate it will
// present, and each renewal loaded later.
func Build(c Config, log *slog.Logger) (*tls.Config, error) {
	leaf, err := c.Check()
	if err != nil {
		return nil, err
	}
	if leaf != nil {
		logCert(log, "using a client certificate for the API", leaf)
	}
	return c.TLS(func(leaf *x509.Certificate, err error) {
		if err != nil {
			log.Warn("cannot load the renewed API client certificate; still using the previous one", "error", err.Error())
			return
		}
		logCert(log, "loaded a renewed API client certificate", leaf)
	})
}

func logCert(log *slog.Logger, msg string, leaf *x509.Certificate) {
	subject, issuer, notAfter, soon := Describe(leaf, ExpiryWarning)
	level := slog.LevelInfo
	if soon {
		level = slog.LevelWarn
		msg += "; it expires soon"
	}
	log.Log(context.Background(), level, msg, "subject", subject, "issuer", issuer,
		"not_after", notAfter.UTC().Format(time.RFC3339))
}
