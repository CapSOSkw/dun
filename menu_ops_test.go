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

// 合并 stdout/stderr，去掉颜色和清屏，计入提示行。合成文案里中文占两列，制表线占一列。
func screenRows(s string) int {
	rows := 0
	for _, line := range strings.Split(s, "\n") {
		col := 0
		for _, c := range line {
			w := 1
			if c >= 0x3000 {
				w = 2
			}
			if col+w > 80 {
				rows++
				col = 0
			}
			col += w
		}
		rows++
	}
	return rows
}

func TestMenuScreen(t *testing.T) {
	three := State{Reality: &Reality{Port: 443}, AnyTLS: &AnyTLS{Port: 8443},
		WS: &WS{Host: "ws.example.com"}, TLS: &TLSHost{Host: "n.example.com"}}
	extra := three
	extra.Argo = &Argo{Host: "a.example.com"}
	ansi := regexp.MustCompile(`\x1b\[[0-9;]*[mHJ]`)
	for _, tc := range []struct {
		name             string
		st               State
		versions, status int
	}{
		{"新装", State{}, 1, 2},
		{"三项", three, 1, 2},
		{"自管Argo", extra, 3, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := fakeApply(t)
			if !tc.st.installed() {
				r.fail = func(string, int) error { return os.ErrNotExist }
			}
			versions := 0
			runOut = func(bin string, args ...string) (string, error) {
				versions++
				return map[string]string{sbBin: "sing-box version " + sbPinned, xrayBin: "Xray " + xrayPinned,
					cfdBin: "cloudflared version " + cfdPinned}[bin], nil
			}
			render := func(input string) string {
				return menuOutput(input, func() { menu(&tc.st) })
			}
			first := ansi.ReplaceAllString(render("0\n"), "")
			t.Logf("首屏 %d 行\n%s", screenRows(first), first)
			if screenRows(first) > 23 || !strings.Contains(first, "请选择") || !strings.Contains(first, "?") {
				t.Fatal("首屏太长或缺少提示")
			}
			want := []string{"  4. "}
			if tc.st.installed() {
				want = []string{"  7. ", "  8. ", " 14. "}
			}
			for _, s := range want {
				if !strings.Contains(first, s) {
					t.Fatalf("缺少常用项 %s", s)
				}
			}
			versions, r.cmds = 0, nil
			out := render("99\nx\n?\nq\n")
			if versions != tc.versions || len(r.cmds) != tc.status || strings.Count(out, "请选择") != 4 ||
				strings.Count(out, "输入有误") != 2 || strings.Count(out, "\033[2J") != 1 {
				t.Fatalf("版本 %d 次，状态 %d 次\n%s", versions, len(r.cmds), out)
			}
			_, full, ok := strings.Cut(ansi.ReplaceAllString(render("?\n0\n"), ""), first)
			if !ok || screenRows(full) > 23 || !strings.Contains(full, "请选择") {
				t.Fatal("展开前首屏不一致，或展开后菜单太长、缺少提示")
			}
			t.Logf("展开 %d 行\n%s", screenRows(full), full)
			for i := 1; i <= 21; i++ {
				if !strings.Contains(full, fmt.Sprintf(" %d. ", i)) {
					t.Fatalf("完整菜单缺少 %d", i)
				}
			}
		})
	}
}
