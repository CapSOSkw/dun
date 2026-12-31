package main

import (
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
)

// 只在内存里应答 CF 和 ACME。订单直接就绪，不查 DNS，也不访问真实服务。
type noticeTransport struct{ failCert bool }

func (tr noticeTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	const ca = "https://ca.example.com"
	h := make(http.Header)
	h.Set("Replay-Nonce", "synthetic")
	code, body := 200, "{}"
	switch p := req.URL.Path; {
	case strings.HasPrefix(p, "/client/v4/"):
		body = `{"success":true}`
	case p == "/directory":
		if tr.failCert {
			return nil, os.ErrPermission
		}
		body = `{"newNonce":"https://ca.example.com/nonce","newAccount":"https://ca.example.com/account","newOrder":"https://ca.example.com/orders"}`
	case p == "/nonce":
	case p == "/account":
		code = 201
		h.Set("Location", ca+"/account/1")
	case p == "/orders":
		code = 201
		h.Set("Location", ca+"/order")
	case p == "/order":
		body = `{"status":"ready","finalize":"https://ca.example.com/finalize"}`
	case p == "/finalize":
		body = `{"status":"valid","certificate":"https://ca.example.com/cert"}`
	case p == "/cert":
		body = "-----BEGIN CERTIFICATE-----\nYQ==\n-----END CERTIFICATE-----\n"
	default:
		return nil, fmt.Errorf("unexpected request path %s", p)
	}
	return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body))}, nil
}

func TestSubNotice(t *testing.T) {
	const token = "tok-synthetic-test"
	const node = "https://node.example.com"
	reality := func(port int) *State {
		return &State{Token: token, TLS: &TLSHost{Host: "node.example.com"},
			Reality: &Reality{Port: port, PubPort: port, Fallback: 21003}}
	}
	ws := func(st *State) *State {
		st.WS = &WS{Host: "ws.example.com", Port: 2080, PubPort: 2080, Inner: 21004}
		return st
	}
	argo := func(st *State) *State {
		st.Argo = &Argo{Host: "argo.example.com", Inner: 21010, Web: 21011, External: true}
		return st
	}
	anyTLS := func() *State {
		return &State{Token: token, TLS: &TLSHost{Host: "node.example.com"}, AnyTLS: &AnyTLS{Port: 443, PubPort: 443}}
	}
	mapped := reality(8443)
	mapped.PortMode, mapped.Reality.Port = portMapped, 4443
	noToken := reality(443)
	noToken.Token = ""
	for _, tc := range []struct {
		name             string
		st               *State
		run              func(*State)
		input, newOrigin string
		auto             bool
		failure          string
	}{
		{"443-to-8443", reality(443), changePort, "1\n8443\n", node + ":8443", false, ""},
		{"8443-to-443", reality(8443), changePort, "1\n443\n", node, false, ""},
		{"8443-to-9443", reality(8443), changePort, "1\n9443\n", node + ":9443", false, ""},
		{"remove-ws-443", ws(reality(443)), removeWS, "", node, false, ""},
		{"remove-ws-8443", ws(reality(8443)), removeWS, "", node + ":8443", false, ""},
		{"remove-argo-ws", argo(ws(reality(443))), removeArgo, "y\n", "https://ws.example.com", false, ""},
		{"remove-argo-reality", argo(reality(8443)), removeArgo, "y\n", node + ":8443", false, ""},
		{"rehost", reality(8443), changeNodeHost, "new\n", "new-host", false, ""},
		{"install-ws", reality(443), installWS, "2080\nws\n", "https://ws.example.com", false, ""},
		{"install-first-ws", &State{Token: token}, installWS, "2080\nws\n", "", false, ""},
		{"install-ws-behind-argo", argo(reality(443)), installWS, "2080\nws\n", "", false, ""},
		{"port-behind-ws", ws(reality(443)), changePort, "1\n8443\n", "", true, ""},
		{"port-behind-argo", argo(reality(443)), changePort, "1\n8443\n", "", true, ""},
		{"mapped", mapped, changePort, "1\n5443\n2\n8443\n", "", true, ""},
		{"remove-ws-behind-argo", argo(ws(&State{Token: token})), removeWS, "", "", false, ""},
		{"remove-last-ws", ws(&State{Token: token}), removeWS, "", "", false, ""},
		{"remove-last-argo", argo(&State{Token: token}), removeArgo, "y\n", "", false, ""},
		{"remove-last-reality", reality(443), removeReality, "", "", false, ""},
		{"no-token", noToken, changePort, "1\n8443\n", "", false, ""},
		{"anytls-only", anyTLS(), changePort, "1\n8443\n", "", false, ""},
		{"rehost-behind-ws", ws(reality(443)), changeNodeHost, "new\n", "", true, ""},
		{"rehost-behind-argo", argo(reality(443)), changeNodeHost, "new\n", "", true, ""},
		{"rehost-anytls", anyTLS(), changeNodeHost, "new\n", "", false, ""},
		{"port-failed", reality(443), changePort, "1\n8443\n", "", false, "bad config"},
		{"ws-failed", ws(reality(443)), removeWS, "", "", false, "bad config"},
		{"argo-failed", argo(reality(443)), removeArgo, "y\n", "", false, "bad config"},
		{"rehost-failed", reality(443), changeNodeHost, "new\n", "", false, "bad config"},
		{"cert-failed", reality(443), changeNodeHost, "new\n", "", false, "证书申请失败"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fakeApply(t)
			fakeProc(t, "")
			oldCF, oldTransport := cfCur, http.DefaultTransport
			t.Cleanup(func() { cfCur, http.DefaultTransport = oldCF, oldTransport })
			cfCur, http.DefaultTransport = &CF{}, noticeTransport{tc.failure == "证书申请失败"}
			if tc.failure == "bad config" {
				r.check = func(string) error { return os.ErrInvalid }
			}
			st := tc.st
			st.Zone = &Zone{ID: "z", Name: "example.com"}
			old := subBase(st)
			var died any
			out := menuOutput(tc.input, func() {
				defer func() { died = recover() }()
				tc.run(st)
			})
			if tc.failure != "" {
				if died != "die" || !strings.Contains(out, tc.failure) {
					t.Fatalf("expected %s, got %v\n%s", tc.failure, died, out)
				}
			} else if died != nil || r.writes[statePath] == 0 {
				t.Fatalf("operation did not apply: %v\n%s", died, out)
			}
			if st == mapped && (st.Reality.Port != 5443 || st.Reality.PubPort != 8443) {
				t.Fatalf("mapped ports: %+v", st.Reality)
			}
			if strings.Contains(out, "订阅会自动更新") != tc.auto {
				t.Fatalf("auto update = %t wanted\n%s", tc.auto, out)
			}
			wantOffline := tc.failure == "" && old != "" && subBase(st) == ""
			if strings.Contains(out, "在线订阅已停用") != wantOffline {
				t.Fatalf("offline = %t wanted\n%s", wantOffline, out)
			}
			if tc.newOrigin == "" {
				if strings.Contains(out, "订阅地址已变更") || strings.Contains(out, "替换订阅地址") ||
					strings.Contains(out, "/sub") || strings.Contains(out, "/clash") {
					t.Fatalf("unexpected notice\n%s", out)
				}
				return
			}
			origin := tc.newOrigin
			if origin == "new-host" {
				if !strings.HasPrefix(st.TLS.Host, "new.") {
					t.Fatal(st.TLS.Host)
				}
				origin = "https://" + st.TLS.Host + ":8443"
			}
			base := origin + "/" + token
			if strings.Contains(out, old+"/") || strings.Contains(out, ":443/") {
				t.Fatalf("unexpected old URL or explicit default port\n%s", out)
			}
			for _, want := range []string{"订阅地址已变更", base + "/sub", base + "/clash", "客户端", "替换订阅地址"} {
				if !strings.Contains(out, want) {
					t.Fatalf("want %q and only new URLs\n%s", want, out)
				}
			}
		})
	}
}
