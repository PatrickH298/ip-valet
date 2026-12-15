package tlsclient

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

type connNumber struct{}

// misdirecting starts an HTTPS server that, as Traefik does with a connection
// opened under other TLS settings, answers 421 Misdirected Request to every
// request on its first `refused` connections. Requests on later connections
// get the connection's number, the protocol, the method and the body. It
// returns the TLS settings to reach it, and the number of requests it saw.
func misdirecting(t *testing.T, refused int32) (*httptest.Server, *tls.Config, *atomic.Int32) {
	t.Helper()
	var conns, requests atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		n := r.Context().Value(connNumber{}).(int32)
		if n <= refused {
			http.Error(w, http.StatusText(http.StatusMisdirectedRequest), http.StatusMisdirectedRequest)
			return
		}
		b, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%d %s %s %s", n, r.Proto, r.Method, b)
	}))
	srv.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, connNumber{}, conns.Add(1))
	}
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return srv, &tls.Config{RootCAs: roots}, &requests
}

func send(t *testing.T, c *http.Client, req *http.Request) (int, string) {
	t.Helper()
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, string(b)
}

func TestTransportSendsMisdirectedAgainOnNewConnection(t *testing.T) {
	srv, conf, requests := misdirecting(t, 1)
	c := &http.Client{Transport: Transport(conf)}

	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if code, body := send(t, c, req); code != http.StatusOK || body != "2 HTTP/2.0 GET " {
		t.Fatalf("GET: %d %q; want 200 from connection 2 over HTTP/2", code, body)
	}
	// The request after it stays on the new connection.
	req, _ = http.NewRequest(http.MethodGet, srv.URL, nil)
	if code, body := send(t, c, req); code != http.StatusOK || !strings.HasPrefix(body, "2 ") {
		t.Fatalf("second GET: %d %q; want 200 from connection 2", code, body)
	}
	if n := requests.Load(); n != 3 {
		t.Errorf("server saw %d requests; want 3 (one refused, sent again, one more)", n)
	}
}

func TestTransportSendsBodyAgain(t *testing.T) {
	srv, conf, _ := misdirecting(t, 1)
	c := &http.Client{Transport: Transport(conf)}
	req, _ := http.NewRequest(http.MethodPost, srv.URL, bytes.NewReader([]byte(`{"a":1}`)))
	if code, body := send(t, c, req); code != http.StatusOK || body != `2 HTTP/2.0 POST {"a":1}` {
		t.Fatalf("POST: %d %q; want 200 with the same body, from connection 2", code, body)
	}
}

func TestTransportBodyThatCannotBeSentAgain(t *testing.T) {
	srv, conf, requests := misdirecting(t, 1)
	c := &http.Client{Transport: Transport(conf)}
	req, _ := http.NewRequest(http.MethodPost, srv.URL, io.NopCloser(strings.NewReader("once")))
	req.GetBody = nil
	code, body := send(t, c, req)
	if code != http.StatusMisdirectedRequest || !strings.Contains(body, "Misdirected Request") {
		t.Fatalf("POST with a one-time body: %d %q; want the 421 and its body", code, body)
	}
	// The refused connection is gone all the same: the next request gets through.
	req, _ = http.NewRequest(http.MethodGet, srv.URL, nil)
	if code, body := send(t, c, req); code != http.StatusOK || !strings.HasPrefix(body, "2 ") {
		t.Fatalf("GET after it: %d %q; want 200 from connection 2", code, body)
	}
	if n := requests.Load(); n != 2 {
		t.Errorf("server saw %d requests; want 2", n)
	}
}

func TestTransportSendsAgainOnlyOnce(t *testing.T) {
	srv, conf, requests := misdirecting(t, 2)
	c := &http.Client{Transport: Transport(conf)}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if code, _ := send(t, c, req); code != http.StatusMisdirectedRequest {
		t.Fatalf("GET refused on two connections: %d; want the second 421", code)
	}
	if n := requests.Load(); n != 2 {
		t.Errorf("server saw %d requests; want 2: one try, one more", n)
	}
	// The next call starts afresh, and gets through on connection 3.
	req, _ = http.NewRequest(http.MethodGet, srv.URL, nil)
	if code, body := send(t, c, req); code != http.StatusOK || !strings.HasPrefix(body, "3 ") {
		t.Fatalf("next GET: %d %q; want 200 from connection 3", code, body)
	}
}

func TestTransportWithoutTLSSettings(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "ok")
	}))
	t.Cleanup(srv.Close)
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	if code, body := send(t, &http.Client{Transport: Transport(nil)}, req); code != http.StatusOK || body != "ok" {
		t.Fatalf("plain HTTP: %d %q", code, body)
	}
}
