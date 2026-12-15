package tlsclient

import (
	"bytes"
	"crypto/tls"
	"errors"
	"io"
	"net/http"
)

// Transport returns the HTTP transport for calls to the API: Go's default
// one, with conf (a client certificate, or CAs to trust) when it is not nil,
// which sends a request refused with 421 Misdirected Request once more, on a
// new connection.
//
// An ingress that requires a client certificate can refuse a connection that
// way for as long as it stays open. Traefik answers 421 to every request on a
// connection whose TLS settings are not those of the router the request is
// for, and a connection opened while the API's router was gone (the API
// restarting, or not yet healthy) got its default settings, which ask for no
// certificate. A component calling the API every minute keeps that connection
// open, so it would be refused until restarted. RFC 9110 lets a client send a
// request refused with 421 again on another connection, whatever its method:
// the server did not act on it. Go's transport does not, so this does.
func Transport(conf *tls.Config) http.RoundTripper {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if conf != nil {
		tr.TLSClientConfig = conf
	}
	return misdirected{tr}
}

// maxRefusal bounds how much of a 421's body is kept.
const maxRefusal = 64 << 10

type misdirected struct{ base *http.Transport }

func (m misdirected) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := m.base.RoundTrip(req)
	if err != nil || resp.StatusCode != http.StatusMisdirectedRequest {
		return resp, err
	}
	// Read the refusal and release its connection, then drop the idle
	// connections, that one with them, so the next request opens a new one.
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxRefusal))
	_ = resp.Body.Close()
	m.base.CloseIdleConnections()
	retry, err := again(req)
	if err != nil {
		// The body cannot be sent again: hand back the refusal. The next
		// request goes out on a new connection all the same.
		resp.Body = io.NopCloser(bytes.NewReader(body))
		return resp, nil
	}
	return m.base.RoundTrip(retry)
}

// CloseIdleConnections lets http.Client.CloseIdleConnections reach the
// transport.
func (m misdirected) CloseIdleConnections() { m.base.CloseIdleConnections() }

// again returns req ready to be sent once more, its body rewound.
func again(req *http.Request) (*http.Request, error) {
	r := req.Clone(req.Context())
	if req.Body == nil || req.Body == http.NoBody {
		return r, nil
	}
	if req.GetBody == nil {
		return nil, errors.New("the request body cannot be sent again")
	}
	b, err := req.GetBody()
	if err != nil {
		return nil, err
	}
	r.Body = b
	return r, nil
}
