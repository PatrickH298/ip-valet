// Package healthcheck lets a container check itself. The images have no
// shell and no curl, so the program's own healthcheck command asks its HTTP
// health endpoint, on the address it listens on.
//
// The same package is copied into each component.
package healthcheck

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// URL returns the URL that reaches path on a server listening on
// listenAddr. A wildcard or empty host is reached over loopback.
func URL(listenAddr, path string) (string, error) {
	host, port, err := net.SplitHostPort(listenAddr)
	if err != nil {
		return "", fmt.Errorf("listen address %q: %w", listenAddr, err)
	}
	switch host {
	case "", "0.0.0.0":
		host = "127.0.0.1"
	case "::":
		host = "::1"
	}
	return "http://" + net.JoinHostPort(host, port) + path, nil
}

// Probe asks url and reports an error unless it answers 200 within timeout.
func Probe(url string, timeout time.Duration) error {
	c := &http.Client{Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Get(url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s answered %d %s", url, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

// Check probes path on listenAddr, as the healthcheck command does.
func Check(listenAddr, path string) error {
	u, err := URL(listenAddr, path)
	if err != nil {
		return err
	}
	return Probe(u, 5*time.Second)
}
