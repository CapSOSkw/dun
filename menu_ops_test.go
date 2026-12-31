package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func menuOutput(input string, f func()) string {
	oldIn, oldOut := in, os.Stdout
	defer func() { in, os.Stdout = oldIn, oldOut }()
	in = bufio.NewReader(strings.NewReader(input))
	return captureStderr(func() {
		os.Stdout = os.Stderr
		f()
	})
}

func TestMenuServiceActions(t *testing.T) {
	for _, sys := range []string{"systemd", "openrc"} {
		for i, action := range []string{"restart", "stop", "start"} {
			t.Run(sys+"/"+action, func(t *testing.T) {
				r := fakeApply(t)
				initSys = sys
				(&State{WS: &WS{Host: "ws.example.com"}}).save()
				r.fail = func(cmd string, _ int) error {
					if strings.Contains(cmd, svcBox) {
						return os.ErrPermission
					}
					return nil
				}
				out := menuOutput(fmt.Sprintln(i+1), serviceMenu)
				if !slices.Equal(r.cmds, serviceCommands(sys, action)) ||
					!strings.Contains(out, "dun-sb "+action) || !strings.Contains(out, os.ErrPermission.Error()) ||
					!strings.Contains(out, "dun "+action) || strings.Contains(out, "已重启") || strings.Contains(out, "已停止") {
					t.Fatalf("%v\n%s", r.cmds, out)
				}
			})
		}
	}
}

func serviceCommands(sys, action string) []string {
	if sys == "systemd" {
		return []string{"systemctl " + action + " dun-sb", "systemctl " + action + " dun"}
	}
	return []string{"rc-service dun-sb " + action, "rc-service dun " + action}
}

// 旧版 23 行上限针对折叠首屏。现在要完整显示 21 项，长域名可换行，逐行验列宽和内容。
var wantItems = []string{
	"安装 Reality 偷自己", "安装 AnyTLS", "安装 CF WS", "一起安装 1–3 项",
	"安装 HY2 / TUIC v5（UDP）", "Argo 隧道（VLESS + XHTTP）",
	"订阅与节点链接", "mihomo / Clash 配置", "优选地址和订阅", "伪装站（登录页 / 反代）",
	"修改端口", "重置密码 / UUID", "卸载单个协议", "服务管理与日志", "更新内核", "开启 BBR",
	"IP 变更后同步解析", "更换节点域名", "更换 CF 账号", "更新 dun", "全部卸载",
}

func menuStates() []State {
	three := State{Reality: &Reality{Port: 443, PubPort: 443, UUID: "SECRET-uuid", PrivateKey: "SECRET-key"},
		AnyTLS: &AnyTLS{Port: 8443, Password: "SECRET-password"}, WS: &WS{Host: "ws.example.com", UUID: "SECRET-ws"},
		TLS: &TLSHost{Host: "n.example.com"}, Token: "SECRET-token"}
	all := three
	all.TLS = &TLSHost{Host: strings.Repeat("node.", 18) + "example.com"}
	all.WS = &WS{Host: strings.Repeat("long.", 16) + "ws.example.com"}
	all.Argo = &Argo{Host: "argo.example.com", UUID: "SECRET-argo"}
	all.Hy2 = &Hy2{Port: 5443, HopStart: 24100, HopEnd: 28900, Password: "SECRET-hy2", Obfs: "SECRET-obfs"}
	all.TUIC = &TUIC{Port: 45000, UUID: "SECRET-tuic", Password: "SECRET-tuic-pass"}
	all.Disguise = Disguise{Mode: "proxy", URL: "https://www.example.com/" + strings.Repeat("public/", 12) + "demo"}
	return []State{{}, three, all}
}

// 独立核对样例中的 ASCII、中日韩文字和宽度有歧义的符号，不依赖渲染器的列宽计算。
func sampleCells(s string, ambiguous int) int {
	cells := 0
	for _, r := range s {
		switch {
		case r < 128:
			cells++
		case strings.ContainsRune("─–—·→", r):
			cells += ambiguous
		default:
			cells += 2
		}
	}
	return cells
}

func checkTerminalWidths(t *testing.T, out string, width int) {
	t.Helper()
	for _, line := range strings.Split(out, "\n") {
		for _, ambiguous := range []int{1, 2} {
			cells := sampleCells(line, ambiguous)
			if cells > width {
				t.Fatalf("歧义字符占 %d 列时 %d > %d: %q", ambiguous, cells, width, line)
			}
		}
	}
}

func checkHome(t *testing.T, out string, w int, st State) {
	t.Helper()
	if strings.Contains(out, "\x1b") || strings.Contains(out, "SECRET") || strings.Contains(out, "/sub") || strings.Contains(out, "/clash") {
		t.Fatalf("转义码或敏感字段出现在主菜单\n%s", out)
	}
	checkTerminalWidths(t, out, w)
	joined := strings.ReplaceAll(out, "\n", "")
	want := []string{"dun " + version + " 主菜单", "服务", "节点", "输入编号 1–21   0 / q 退出", "请选择 > "}
	switch {
	case !st.installed():
		want = append(want, "sing-box "+sbPinned+" 未运行", "dun 未运行", "未安装", "Reality / AnyTLS / CF WS", "Hysteria2 / TUIC v5 / Argo", "域名 未配置", "伪装站 未配置")
	case st.Argo == nil:
		want = append(want, "sing-box "+sbPinned+" 运行中", "dun 运行中", "已安装", "Reality 443", "AnyTLS 8443", "CF WS ws.example.com", "未安装", "Hysteria2 / TUIC v5 / Argo", "域名 n.example.com", "伪装站 登录页")
	default:
		want = append(want, "Xray "+xrayPinned+" 运行中", "cloudflared "+cfdPinned+" 运行中", "TCP ", "Reality 443", "AnyTLS 8443", "UDP ", "Hysteria2 5443", "跳跃 24100–28900", "TUIC v5 45000", "入口 ", "CF WS "+st.WS.Host, "Argo "+st.Argo.Host, "域名 "+st.TLS.Host, "伪装站 反代 "+st.Disguise.URL)
		if strings.Contains(out, "未安装") {
			t.Fatal(out)
		}
	}
	for _, s := range want {
		if !strings.Contains(joined, s) {
			t.Fatalf("缺少 %q\n%s", s, out)
		}
	}

	// 用独立的期望顺序匹配整行，防止 1. 误命中 11. 或 21.。
	var columns [2][]string
	tokens := regexp.MustCompile(`安装协议|订阅与伪装|节点维护|服务与系统|[0-9]+\. `)
	for _, line := range strings.Split(out, "\n") {
		for _, loc := range tokens.FindAllStringIndex(line, -1) {
			if strings.HasSuffix(line, " ") {
				t.Fatalf("菜单行末有多余空格: %q", line)
			}
			start := loc[0]
			col := sampleCells(line[:start], 1)
			side := 0
			if w >= 80 && col >= w/2 {
				side = 1
				wantStart := (w + 5) / 2
				for _, ambiguous := range []int{1, 2} {
					if got := sampleCells(line[:start], ambiguous); got != wantStart {
						t.Fatalf("歧义字符占 %d 格时右栏始于第 %d 列，应为第 %d 列: %q", ambiguous, got+1, wantStart+1, line)
					}
				}
				col -= wantStart
			}
			token := line[start:loc[1]]
			if strings.HasSuffix(token, ". ") {
				if col != 0 && !(col == 1 && len(token) == 3) {
					t.Fatalf("编号错列 %q", line)
				}
				token = strings.TrimSpace(strings.SplitN(line[start:], "   ", 2)[0])
			} else if col != 0 {
				t.Fatalf("标题错列 %q", line)
			}
			columns[side] = append(columns[side], token)
		}
	}
	var expected [2][]string
	titles := map[int]string{0: "安装协议", 6: "订阅与伪装", 10: "节点维护", 13: "服务与系统"}
	for i, s := range wantItems {
		side := 0
		if w >= 80 && i >= 10 {
			side = 1
		}
		if title := titles[i]; title != "" {
			expected[side] = append(expected[side], title)
		}
		expected[side] = append(expected[side], fmt.Sprintf("%d. %s", i+1, s))
	}
	for i, col := range columns {
		if !slices.Equal(col, expected[i]) {
			t.Fatalf("第 %d 栏 %q，应为 %q\n%s", i, col, expected[i], out)
		}
	}
}

func TestMenuScreen(t *testing.T) {
	for _, width := range []int{80, 81, 100, 79, 60, 48, 40} {
		for i, st := range menuStates() {
			t.Run(fmt.Sprintf("%d/%d", width, i), func(t *testing.T) {
				r := fakeApply(t)
				t.Setenv("COLUMNS", fmt.Sprint(width))
				t.Setenv("NO_COLOR", "")
				if width < 80 {
					t.Setenv("NO_COLOR", "1")
				}
				oldCF := cfCur
				t.Cleanup(func() { cfCur = oldCF })
				cfCur = &CF{Email: "SECRET@example.com", Key: "SECRET-api"}
				versions, status := 1, 2
				if i == 0 {
					r.fail = func(string, int) error { return os.ErrNotExist }
				}
				if i == 2 {
					versions, status = 3, 4
				}
				probes := 0
				runOut = func(bin string, args ...string) (string, error) {
					probes++
					return map[string]string{sbBin: "sing-box version " + sbPinned, xrayBin: "Xray " + xrayPinned, cfdBin: "cloudflared version " + cfdPinned}[bin], nil
				}
				render := func(input string, homes int) string {
					probes, r.cmds = 0, nil
					out := menuOutput(input, func() { menu(&st) })
					if probes != versions*homes || len(r.cmds) != status*homes || strings.Count(out, "dun "+version+" 主菜单") != homes {
						t.Fatalf("版本 %d 次，状态 %d 次\n%s", probes, len(r.cmds), out)
					}
					return out
				}
				first := render("0\n", 1)
				checkHome(t, first, width, st)
				if out := render("14\n0\nq\n", 2); !strings.HasPrefix(out, first+"dun "+version+" 服务管理") || !strings.HasSuffix(out, first) || strings.Contains(out, "[注意]") {
					t.Fatalf("返回主菜单\n%s", out)
				} else {
					checkTerminalWidths(t, out, width)
				}
				out := render("99\nx\n?\nq\n", 1)
				if !strings.HasPrefix(out, first) || strings.Count(out, "请选择 > ") != 4 || strings.Count(out, "[注意]") != 2 || strings.Count(out, "[提示]") != 1 || strings.Contains(out[len(first):], "1. ") || strings.Contains(out, "\x1b") {
					t.Fatal(out)
				}
			})
		}
	}
}
