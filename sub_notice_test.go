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
	case strings.HasSuffix(p, "/cfd_tunnel") && req.Method == "POST":
		body = `{"success":true,"result":{"id":"test-tunnel","name":"test","token":"tok-synthetic-tunnel"}}`
	case strings.HasSuffix(p, "/cfd_tunnel/test-tunnel"):
		body = `{"success":true,"result":{"connections":[{"colo_name":"test"}]}}`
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

// 走完整菜单和 CLI 分派，捕获提示和 showLinks 的合并输出。
func TestSubNoticeDispatch(t *testing.T) {
	for _, tc := range []struct {
		name, menu, cmd, arg, input string
		fresh, probeFails           bool
	}{
		{"menu-4-fresh", "4", "", "", "443\nnode\n8443\n2080\nws\n", true, false},
		{"cli-all-fresh", "", "install", "all", "443\nnode\n8443\n2080\nws\n", true, false},
		{"menu-4-existing", "4", "", "", "8443\n2080\nws\n", false, false},
		{"cli-all-existing", "", "install", "all", "8443\n2080\nws\n", false, false},
		{"menu-3", "3", "", "", "2080\nws\n", false, false},
		{"cli-ws", "", "install", "ws", "2080\nws\n", false, false},
		{"menu-6", "6", "", "", "argo\n", false, false},
		{"cli-argo", "", "install", "argo", "argo\n", false, false},
		{"menu-6-probe-failed", "6", "", "", "argo\n", false, true},
		{"cli-argo-probe-failed", "", "install", "argo", "argo\n", false, true},
		{"menu-18", "18", "", "", "new\n", false, false},
		{"cli-rehost", "", "rehost", "", "new\n", false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fakeCLI(t)
			fakeProc(t, "")
			oldCF, oldTransport, oldProbe := cfCur, http.DefaultTransport, argoProbe
			t.Cleanup(func() { cfCur, http.DefaultTransport, argoProbe = oldCF, oldTransport, oldProbe })
			cfCur, http.DefaultTransport = &CF{}, noticeTransport{}
			initSys = "" // writeServices 不写 systemd 或 OpenRC 服务文件
			for _, bin := range []string{xrayBin, cfdBin} {
				if err := writeFileAtomic(bin, nil, 0600); err != nil {
					t.Fatal(err)
				}
			}
			argoProbe = func(st *State) {
				if tc.probeFails {
					warn("从外面打开 https://%s/ 不正常：HTTP 502", st.Argo.Host)
				}
			}
			st := &State{Zone: &Zone{ID: "z", Name: "example.com", Account: "test"}}
			if !tc.fresh {
				st.Token = "tok-synthetic-test"
				st.TLS = &TLSHost{Host: "node.example.com"}
				st.Reality = &Reality{Port: 443, PubPort: 443, Fallback: 21003}
			}
			st.save()
			oldBase := subBase(st)
			input := tc.input + "n\n"
			if tc.menu == "3" {
				input = tc.input + "y\n" // 二维码标题也不能重复打印订阅地址
			}
			if tc.menu != "" {
				input = tc.menu + "\n" + input + "\n0\n"
			}
			out := menuOutput(input, func() { dispatch([]string{tc.cmd, tc.arg}) })
			st = loadState()
			base := subBase(st)
			if base == "" || base == oldBase ||
				((tc.menu == "4" || tc.arg == "all") && (st.Reality == nil || st.AnyTLS == nil || st.WS == nil)) {
				t.Fatal("operation did not complete")
			}
			if tc.fresh {
				if strings.Contains(out, "订阅地址已变更") || strings.Contains(out, "替换订阅地址") {
					t.Error("fresh install reported a change")
				}
			} else if strings.Count(out, "订阅地址已变更") != 1 || !strings.Contains(out, "替换订阅地址") {
				t.Error("expected a single change notice with client guidance")
			}
			for _, suffix := range []string{"/sub", "/clash"} {
				if n := strings.Count(out, base+suffix); n != 1 {
					t.Errorf("%s printed %d times", suffix, n)
				}
			}
			if tc.menu == "3" && !strings.Contains(out, "通用订阅") {
				t.Error("missing subscription QR caption")
			}
			if tc.probeFails && (!strings.Contains(out, "HTTP 502") || !strings.Contains(out, "确认新订阅地址可访问后") || strings.Contains(out, "请在客户端替换订阅地址")) {
				t.Error("failed probe must defer replacing the subscription")
			}
		})
	}
}

func TestSubNotice(t *testing.T) {
	rehost := func(st *State) { changeNodeHost(st, false) }
	addWS := func(st *State) { installAndShow(st, "ws") }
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
		{"rehost", reality(8443), rehost, "new\n", "new-host", false, ""},
		{"install-ws", reality(443), addWS, "2080\nws\nn\n", "https://ws.example.com", false, ""},
		{"install-first-ws", &State{Token: token}, addWS, "2080\nws\nn\n", "", false, ""},
		{"install-ws-behind-argo", argo(reality(443)), addWS, "2080\nws\nn\n", "", false, ""},
		{"port-behind-ws", ws(reality(443)), changePort, "1\n8443\n", "", true, ""},
		{"port-behind-argo", argo(reality(443)), changePort, "1\n8443\n", "", true, ""},
		{"mapped", mapped, changePort, "1\n5443\n2\n8443\n", "", true, ""},
		{"remove-ws-behind-argo", argo(ws(&State{Token: token})), removeWS, "", "", false, ""},
		{"remove-last-ws", ws(&State{Token: token}), removeWS, "", "", false, ""},
		{"remove-last-argo", argo(&State{Token: token}), removeArgo, "y\n", "", false, ""},
		{"remove-last-reality", reality(443), removeReality, "", "", false, ""},
		{"no-token", noToken, changePort, "1\n8443\n", "", false, ""},
		{"anytls-only", anyTLS(), changePort, "1\n8443\n", "", false, ""},
		{"rehost-behind-ws", ws(reality(443)), rehost, "new\n", "", true, ""},
		{"rehost-behind-argo", argo(reality(443)), rehost, "new\n", "", true, ""},
		{"rehost-anytls", anyTLS(), rehost, "new\n", "", false, ""},
		{"port-failed", reality(443), changePort, "1\n8443\n", "", false, "bad config"},
		{"ws-failed", ws(reality(443)), removeWS, "", "", false, "bad config"},
		{"argo-failed", argo(reality(443)), removeArgo, "y\n", "", false, "bad config"},
		{"rehost-failed", reality(443), rehost, "new\n", "", false, "bad config"},
		{"cert-failed", reality(443), rehost, "new\n", "", false, "证书申请失败"},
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
				if strings.HasPrefix(tc.name, "install-") {
					// 安装后 showLinks 照常列出现有订阅。
					for _, suffix := range []string{"/sub", "/clash"} {
						url := subBase(st) + suffix
						if strings.Count(out, url) != 1 {
							t.Fatalf("expected one %s URL", suffix)
						}
						out = strings.Replace(out, url, "", 1)
					}
				}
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
				if strings.Count(out, want) != 1 {
					t.Fatalf("want %q and only new URLs\n%s", want, out)
				}
			}
		})
	}
}
