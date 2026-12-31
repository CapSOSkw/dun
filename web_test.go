package main

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

const webTimeout = 120 * time.Millisecond

func startWebTest(t *testing.T, srv *http.Server, h2 bool) *httptest.Server {
	t.Helper()
	s := httptest.NewUnstartedServer(nil)
	s.Config = srv
	if srv.TLSConfig != nil {
		s.EnableHTTP2 = h2
		s.TLS = srv.TLSConfig.Clone()
		s.TLS.GetCertificate = nil // 只用 httptest 的证书
		s.StartTLS()
	} else {
		s.Start()
	}
	s.Client().Timeout = 3 * time.Second
	t.Cleanup(s.Close)
	return s
}

func checkSiteIdle(t *testing.T, srv *http.Server, proto int) {
	t.Helper()
	isolatePaths(t)
	if srv.IdleTimeout <= 0 || srv.ReadHeaderTimeout <= 0 {
		t.Fatal("missing idle or header timeout")
	}
	srv.IdleTimeout = webTimeout
	closed := make(chan time.Time, 2)
	srv.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateClosed {
			closed <- time.Now()
		}
	}
	s := startWebTest(t, srv, proto == 2)
	var lastRequest time.Time
	for _, path := range []string{"/", "/token/sub"} {
		lastRequest = time.Now()
		resp, err := s.Client().Get(s.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || resp.StatusCode != 200 || resp.ProtoMajor != proto || resp.Close {
			t.Fatalf("%s: %s %s, close=%v, err=%v", path, resp.Proto, resp.Status, resp.Close, err)
		}
		if path == "/" && len(body) == 0 || path == "/token/sub" && resp.Header.Get("Profile-Update-Interval") != "6" {
			t.Fatalf("wrong route for %s", path)
		}
	}
	select {
	case end := <-closed:
		if end.Sub(lastRequest) < webTimeout {
			t.Fatal("closed before idle timeout")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("idle keep-alive still open")
	}
}

func TestFallbackIdle(t *testing.T) {
	for _, proto := range []int{1, 2} {
		t.Run(fmt.Sprintf("HTTP%d", proto), func(t *testing.T) {
			checkSiteIdle(t, fallbackServer(&State{Token: "token"}), proto)
		})
	}
}

func dialWebTLS(t *testing.T, srv *http.Server, proto string) net.Conn {
	t.Helper()
	s := startWebTest(t, srv, proto == "h2")
	cfg := s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.NextProtos = []string{proto}
	c, err := tls.Dial("tcp", s.Listener.Addr().String(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	if c.ConnectionState().NegotiatedProtocol != proto {
		t.Fatal("ALPN mismatch")
	}
	c.SetDeadline(time.Now().Add(3 * time.Second))
	return c
}

func TestFallbackStalledBody(t *testing.T) {
	srv := fallbackServer(&State{})
	if srv.ReadTimeout <= 0 {
		t.Fatal("missing fallback read timeout")
	}
	srv.ReadTimeout = webTimeout
	result := make(chan error, 1)
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, err := io.Copy(io.Discard, r.Body)
		result <- err
	})
	c := dialWebTLS(t, srv, "http/1.1")
	if _, err := io.WriteString(c, "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: 2\r\n\r\na"); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-result:
		var ne net.Error
		if !errors.As(err, &ne) || !ne.Timeout() {
			t.Fatalf("read error = %v, want timeout", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("body read hung")
	}
}

func TestFallbackWriteTimeout(t *testing.T) {
	srv := fallbackServer(&State{})
	if srv.WriteTimeout <= 0 {
		t.Fatal("missing fallback write timeout")
	}
	srv.WriteTimeout = webTimeout
	result := make(chan error, 1)
	srv.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		io.WriteString(w, "first")
		if err := rc.Flush(); err != nil {
			result <- err
			return
		}
		time.Sleep(2 * webTimeout)
		_, err := io.WriteString(w, "late")
		if err == nil {
			err = rc.Flush() // 小块写入可能只进了缓冲区
		}
		result <- err
	})
	s := startWebTest(t, srv, false)
	resp, err := s.Client().Get(s.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if resp.ProtoMajor != 1 || string(body) != "first" || err == nil {
		t.Fatalf("%s body=%q, err=%v", resp.Proto, body, err)
	}
	var ne net.Error
	if err := <-result; !errors.As(err, &ne) || !ne.Timeout() {
		t.Fatalf("late write = %v, want timeout", err)
	}
}

func TestFallbackProxyBody(t *testing.T) {
	canceled := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		if r.URL.Path == "/stall" {
			<-r.Context().Done()
			close(canceled)
			return
		}
		io.WriteString(w, "last")
	}))
	t.Cleanup(up.Close)
	p := proxyHandler(up.URL).(*disguiseProxy)
	if p.timeout <= 0 || p.timeout > time.Minute {
		t.Fatalf("disguise timeout = %v", p.timeout)
	}
	p.timeout = 2 * webTimeout
	srv := fallbackServer(&State{})
	srv.Handler = p
	srv.WriteTimeout = webTimeout
	s := startWebTest(t, srv, false)
	for _, path := range []string{"/healthy", "/stall"} {
		start := time.Now()
		resp, err := s.Client().Get(s.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if resp.StatusCode != 200 || resp.ProtoMajor != 1 {
			t.Fatalf("%s: %s %s", path, resp.Proto, resp.Status)
		}
		if path == "/healthy" {
			if err != nil || string(body) != "firstlast" {
				t.Fatalf("healthy body=%q, err=%v", body, err)
			}
			continue
		}
		if d := time.Since(start); string(body) != "first" || !errors.Is(err, io.ErrUnexpectedEOF) || d < p.timeout || d > time.Second {
			t.Fatalf("stalled body=%q after %v, err=%v", body, d, err)
		}
		select {
		case <-canceled:
		case <-time.After(time.Second):
			t.Fatal("upstream request still open")
		}
	}
}

func TestFallbackH2UnansweredPing(t *testing.T) {
	srv := fallbackServer(&State{})
	if srv.HTTP2 == nil || srv.HTTP2.SendPingTimeout <= 0 || srv.HTTP2.PingTimeout <= 0 {
		t.Fatal("missing HTTP/2 ping deadlines")
	}
	srv.HTTP2.SendPingTimeout, srv.HTTP2.PingTimeout = webTimeout, webTimeout
	c := dialWebTLS(t, srv, "h2")
	// 客户端发连接前言和空 SETTINGS，此后只读，不答 PING。
	if _, err := io.WriteString(c, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n\x00\x00\x00\x04\x00\x00\x00\x00\x00"); err != nil {
		t.Fatal(err)
	}
	ping := false
	for {
		var h [9]byte
		_, err := io.ReadFull(c, h[:])
		if err == io.EOF && ping {
			return
		}
		if err != nil {
			t.Fatalf("ping=%v, read: %v", ping, err)
		}
		ping = ping || h[3] == 6
		size := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
		if _, err := io.CopyN(io.Discard, c, int64(size)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestDisguiseProxy(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/stall" {
			<-r.Context().Done()
			return
		}
		if r.Header.Get("Origin") != "http://"+r.Host || r.Referer() != "" {
			t.Error("wrong origin or referer")
		}
		w.Header().Set("Location", "http://"+r.Host+"/next")
		w.Header().Set("Alt-Svc", "h3=\":443\"")
		io.WriteString(w, "ok")
	}))
	t.Cleanup(up.Close)
	p := proxyHandler(up.URL).(*disguiseProxy)
	tr, ok := p.Transport.(*http.Transport)
	if !ok || tr == http.DefaultTransport || tr.ResponseHeaderTimeout <= 0 || tr.TLSHandshakeTimeout <= 0 || tr.ExpectContinueTimeout <= 0 || tr.IdleConnTimeout <= 0 {
		t.Fatal("missing dedicated bounded transport")
	}
	tr.ResponseHeaderTimeout = webTimeout
	s := startWebTest(t, &http.Server{Handler: p}, false)
	req, _ := http.NewRequest("GET", s.URL, nil)
	req.Header.Set("Origin", "https://example.org")
	req.Header.Set("Referer", "https://example.org/path")
	resp, err := s.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, err := io.ReadAll(resp.Body)
	resp.Body.Close()
	if err != nil || resp.StatusCode != 200 || string(body) != "ok" || resp.Header.Get("Location") != "/next" || resp.Header.Get("Alt-Svc") != "" {
		t.Fatalf("proxy: %s %v %q %v", resp.Status, resp.Header, body, err)
	}
	start := time.Now()
	resp, err = s.Client().Get(s.URL + "/stall")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if d := time.Since(start); resp.StatusCode != 502 || d < webTimeout || d > time.Second {
		t.Fatalf("stalled target: %s after %v", resp.Status, d)
	}
}

func cfOrigin(st *State) *http.Server {
	h := siteHandler(st, true)
	return streamServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.RemoteAddr = "104.16.1.1:1234"
		h.ServeHTTP(w, r)
	}))
}

func TestCFOrigin(t *testing.T) {
	st := &State{Token: "token", WS: &WS{Path: "/ws"}}
	checkSiteIdle(t, cfOrigin(st), 1)
	s := startWebTest(t, streamServer(siteHandler(st, true)), false)
	_, err := s.Client().Get(s.URL + "/token/sub")
	if !errors.Is(err, io.EOF) {
		t.Fatalf("non-CF client: want silent close, got %v", err)
	}
}

func TestCFWebSocket(t *testing.T) {
	// RFC 6455 的握手和带掩码的 Hello 帧。
	const request = "GET /ws HTTP/1.1\r\nHost: localhost\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
	const response = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
	const masked = "\x81\x85\x37\xfa\x21\x3d\x7f\x9f\x4d\x51\x58"
	const reply = "\x81\x05Hello"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		io.WriteString(c, response)
		for range 2 {
			var buf [len(masked)]byte
			if _, err := io.ReadFull(rw, buf[:]); err != nil || string(buf[:]) != masked {
				t.Errorf("upstream frame %x: %v", buf, err)
				return
			}
			io.WriteString(c, reply)
		}
	}))
	t.Cleanup(up.Close)
	srv := cfOrigin(&State{WS: &WS{Path: "/ws", Inner: up.Listener.Addr().(*net.TCPAddr).Port}})
	if srv.ReadTimeout != 0 || srv.WriteTimeout != 0 {
		t.Fatal("streaming must not have a read/write deadline")
	}
	srv.IdleTimeout = webTimeout
	s := startWebTest(t, srv, false)
	c, err := net.DialTimeout("tcp", s.Listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))
	io.WriteString(c, request)
	br := bufio.NewReader(c)
	resp, err := http.ReadResponse(br, nil)
	if err != nil || resp.StatusCode != 101 || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("upgrade: %v %v", resp, err)
	}
	for i := range 2 {
		if i == 1 {
			time.Sleep(3 * webTimeout)
		}
		io.WriteString(c, masked)
		var buf [len(reply)]byte
		if _, err := io.ReadFull(br, buf[:]); err != nil || string(buf[:]) != reply {
			t.Fatalf("client frame %x: %v", buf, err)
		}
	}
}

func TestArgoStream(t *testing.T) {
	resume := make(chan struct{})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "first")
		w.(http.Flusher).Flush()
		select {
		case <-resume:
			io.WriteString(w, "last")
		case <-r.Context().Done():
		}
	}))
	t.Cleanup(up.Close)
	st := &State{Argo: &Argo{Path: "/xh", Inner: up.Listener.Addr().(*net.TCPAddr).Port}}
	srv := streamServer(argoHandler(st))
	srv.IdleTimeout = webTimeout
	s := startWebTest(t, srv, false)
	resp, err := s.Client().Get(s.URL + "/xh/session")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var first [5]byte
	if _, err := io.ReadFull(resp.Body, first[:]); err != nil || string(first[:]) != "first" {
		t.Fatalf("first chunk: %q %v", first, err)
	}
	time.Sleep(3 * webTimeout)
	close(resume)
	body, err := io.ReadAll(resp.Body)
	if err != nil || resp.StatusCode != 200 || string(body) != "last" {
		t.Fatalf("stream: %s %q %v", resp.Status, body, err)
	}
}
