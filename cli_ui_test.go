package main

import (
	"bufio"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func TestDisplayCells(t *testing.T) {
	for s, n := range map[string]int{"- 1.": 4, "─–—·": 8, "主菜单": 6, "Ａ（中）": 8, "e\u0301": 1, "\033[H\033[2J\033[32m运行中\033[0m": 6, "ひらがな 한글": 13} {
		if got := displayWidth(s); got != n {
			t.Errorf("%q: %d, want %d", s, got, n)
		}
	}
	for _, s := range []string{"123Ａbc中文─", "\033[33m未运行\033[0m abc"} {
		wrapped := wrapCells(s, 4)
		if strings.ReplaceAll(wrapped, "\n", "") != s {
			t.Fatal(wrapped)
		}
		for _, line := range strings.Split(wrapped, "\n") {
			if displayWidth(line) > 4 {
				t.Fatal(line)
			}
		}
	}
	for val, want := range map[string]int{"": 80, "-1": 80, "0": 80, "abc": 80, "48": 48} {
		t.Setenv("COLUMNS", val)
		menuOutput("", func() {
			if w := termWidth(os.Stdout); w != want {
				t.Errorf("COLUMNS %q: %d", val, w)
			}
		})
	}
}

func TestTerminalStyles(t *testing.T) {
	fakeApply(t)
	oldTTY, oldWidth := isTTY, termWidth
	t.Cleanup(func() { isTTY, termWidth = oldTTY, oldWidth })
	isTTY = func(*os.File) bool { return true }
	termWidth = func(*os.File) int { return 80 }
	st := menuStates()[1]
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "")
	render := func() string {
		return menuOutput("?\nq\n", func() {
			menu(&st)
			ok("ok")
			warn("warn")
			errorLine("failure")
			showQR("demo")
		})
	}
	color := render()
	for _, s := range []string{"\x1b[H\x1b[2J", "\x1b[32m运行中", "\x1b[36m[提示]", "\x1b[32m[成功]", "\x1b[33m[注意]", "\x1b[31m[错误]"} {
		if strings.Count(color, s) == 0 {
			t.Fatal(color)
		}
	}
	if strings.Count(color, "安装协议") != 1 {
		t.Fatal(color)
	}
	plain := ansiCSI.ReplaceAllString(color, "")
	t.Setenv("NO_COLOR", "1")
	if out := render(); out != plain {
		t.Fatalf("NO_COLOR:\n%s", out)
	}
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "dumb")
	if out := render(); out != plain {
		t.Fatalf("dumb:\n%s", out)
	}
}

func TestServiceMenuFeedback(t *testing.T) {
	r := fakeCLI(t)
	syncedState(t)
	t.Setenv("COLUMNS", "48")
	out := menuOutput("\n0\n", serviceMenu)
	if !slices.Equal(r.cmds, serviceCommands("systemd", "restart")) {
		t.Fatal(r.cmds)
	}
	for _, s := range []string{"dun " + version + " 服务管理", "服务操作", "1. 重启 [默认]", "2. 停止", "3. 启动", "查看日志", "4. 最近 80 行", "5. 实时日志（Ctrl+C 退出）", "0 返回主菜单   直接回车将重启服务", "[成功] dun-sb restart", "[成功] dun restart"} {
		if !strings.Contains(out, s) {
			t.Fatalf("缺少 %s\n%s", s, out)
		}
	}
	r.fail = func(cmd string, _ int) error {
		if strings.Contains(cmd, svcBox) {
			return os.ErrPermission
		}
		return nil
	}
	out = menuOutput("1\n0\n", serviceMenu)
	if !strings.Contains(out, "[错误] dun-sb restart 失败") || !strings.Contains(out, "[成功] dun restart") || strings.Contains(out, "\x1b") {
		t.Fatal(out)
	}
	for input, n := range map[string]string{"4\n": "80", "5\n": "30"} {
		called := false
		runTTY = func(name string, args ...string) error {
			called = true
			if name != "journalctl" || !strings.Contains(strings.Join(args, " "), "-n "+n+" ") || slices.Contains(args, "-f") != (n == "30") {
				t.Fatal(name, args)
			}
			return nil
		}
		menuOutput(input, serviceMenu)
		if !called {
			t.Fatal(input)
		}
	}
}

func TestFreshServiceMenu(t *testing.T) {
	r := fakeCLI(t)
	out := menuOutput("14\n1\n\n4\n0\nq\n", func() { menu(&State{}) })
	status := []string{"systemctl is-active --quiet dun-sb", "systemctl is-active --quiet dun"}
	if !slices.Equal(r.cmds, slices.Concat(status, status)) {
		t.Fatal(r.cmds)
	}
	for _, s := range []string{"sing-box 运行中", "dun 运行中", "域名 未配置", "dun " + version + " 主菜单"} {
		if strings.Count(out, s) != 2 {
			t.Fatalf("缺少 %q\n%s", s, out)
		}
	}
	if !strings.Contains(out, "[提示] 尚未安装协议，没有可操作的服务。") || strings.Count(out, "[注意] 请输入 0 返回主菜单。") != 3 ||
		strings.Contains(out, "服务操作") || strings.Contains(out, "查看日志") || strings.Contains(out, "按回车继续") {
		t.Fatal(out)
	}
}

func TestServiceMenuLoop(t *testing.T) {
	r := fakeCLI(t)
	st := syncedState(t)
	logs := 0
	runTTY = func(name string, args ...string) error {
		logs++
		if name != "journalctl" || slices.Contains(args, "-f") != (logs == 2) {
			t.Fatal(name, args)
		}
		return nil
	}
	r.fail = func(cmd string, _ int) error {
		if strings.HasPrefix(cmd, "systemctl stop ") {
			return os.ErrPermission
		}
		return nil
	}
	out := menuOutput("14\nx\n\n2\n4\n5\n3\n0\nq\n", func() { menu(st) })
	if logs != 2 || strings.Count(out, "dun "+version+" 主菜单") != 2 || strings.Contains(out, "按回车继续") ||
		strings.Count(out, "[错误]") != 2 || strings.Count(out, "[成功]") != 4 || strings.Count(out, "[注意]") != 1 {
		t.Fatal(out)
	}
	for _, unit := range []string{svcBox, svcWeb} {
		if !strings.Contains(out, "[错误] "+unit+" stop 失败") || !strings.Contains(out, "[成功] "+unit+" start") {
			t.Fatal(out)
		}
	}
	for _, input := range []string{"", "1\n", "4\n"} {
		r.cmds = nil
		logs = 0
		menuOutput(input, serviceMenu)
		if (input == "1\n" && !slices.Equal(r.cmds, serviceCommands("systemd", "restart"))) ||
			(input != "1\n" && len(r.cmds) != 0) || (input == "4\n") != (logs == 1) {
			t.Fatal(input, r.cmds, logs)
		}
	}
}

func TestPlainSubmenus(t *testing.T) {
	fakeApply(t)
	t.Setenv("NO_COLOR", "1")
	t.Setenv("COLUMNS", "48")
	st := menuStates()[2]
	for title, f := range map[string]func(){
		"伪装站":     func() { disguiseMenu(&st) },
		"优选地址和订阅": func() { cfipMenu(&st) },
		"Argo 隧道": func() { argoMenu(&st) },
		"选择协议": func() {
			if pickProto(&st) != "" {
				t.Fatal("未取消")
			}
		},
		"安装 HY2 / TUIC v5（UDP）": func() { installUDP(&st) },
	} {
		out := menuOutput("0\n", f)
		if strings.Contains(out, "\x1b") || !strings.HasPrefix(out, "dun "+version+" "+title) || !strings.Contains(out, "0 返回") || !strings.Contains(out, "请选择 > ") {
			t.Fatal(out)
		}
	}
	st.Argo.External = true
	st.Argo.TName = "shared-example"
	st.TUIC = nil
	out := menuOutput("q\n", func() { menu(&st) })
	if !strings.Contains(out, "隧道 复用 shared-example") || strings.Contains(out, "cloudflared") || !strings.Contains(out, "未安装  TUIC v5") {
		t.Fatal(out)
	}
}

func TestMenuPrivateProxy(t *testing.T) {
	fakeApply(t)
	t.Setenv("COLUMNS", "80")
	st := menuStates()[1]
	st.Token = "synthetic"
	render := func(raw string) string {
		st.Disguise = Disguise{Mode: "proxy", URL: raw}
		return strings.ReplaceAll(menuOutput("q\n", func() { menu(&st) }), "\n", "")
	}
	for _, raw := range []string{
		"https://user:secret-pass@example.com",
		"https://user@example.com",
		"https://n.example.com/synthetic/clash",
		"https://n.example.com/synthetic/sub",
		"https://n.example.com/%73ynthetic/clash",
		"https://n.example.com/syn%74hetic/sub",
		"https://n.example.com/p?k=%73ynthetic",
		"https://n.example.com/p#%73ynthetic",
		"https://n.example.com/%2573ynthetic",
		"https://n.example.com/%2573y%6Eth%65tic",
		"https://n.example.com/%53YNTHETIC",
		"https:%73ynthetic",
		"https://n.example.com/%ZZ/secret",
		"https://n.example.com/p?q=%7",
		"https://n.example.com/p#%25ZZ",
		"://bad-secret",
	} {
		t.Run(raw, func(t *testing.T) {
			out := render(raw)
			if !strings.Contains(out, "反代 [已隐藏]") || strings.Contains(out, raw) ||
				strings.Contains(strings.ToLower(out), st.Token) || strings.Contains(out, "secret") {
				t.Fatal(out)
			}
		})
	}
	for _, raw := range []string{
		menuStates()[2].Disguise.URL,
		"https://www.example.com/a%20b/%E4%B8%AD%E6%96%87?q=a%20b#demo",
	} {
		t.Run(raw, func(t *testing.T) {
			if out := render(raw); !strings.Contains(out, "反代 "+raw) {
				t.Fatal(out)
			}
		})
	}
}

func TestMenuPortNotice(t *testing.T) {
	fakeApply(t)
	fakeProc(t, "")
	st := &State{Reality: &Reality{Port: 443, PubPort: 443, Fallback: 21003}, TLS: &TLSHost{Host: "n.example.com"}, Token: "synthetic"}
	out := menuOutput("11\n1\n8443\n\nq\n", func() { menu(st) })
	for _, s := range []string{"[注意] 订阅地址已变更", "替换订阅地址", "https://n.example.com:8443/synthetic/sub", "https://n.example.com:8443/synthetic/clash", "Reality 8443"} {
		if strings.Count(out, s) != 1 {
			t.Fatalf("%s\n%s", s, out)
		}
	}
	if strings.Contains(out, "\x1b") || strings.Count(out, "主菜单") != 2 {
		t.Fatal(out)
	}
}

// 分别捕获数据和交互提示，不能把提示混入客户端读取的 stdout。
func pipedCLI(cmd, input string) (code int, stdout, stderr string) {
	oldIn, oldOut, oldArgs, oldExit := in, os.Stdout, os.Args, dieExit
	defer func() { in, os.Stdout, os.Args, dieExit = oldIn, oldOut, oldArgs, oldExit }()
	in = bufio.NewReader(strings.NewReader(input))
	dieExit = func(n int) { code = n; panic("exit") }
	stdout = captureStderr(func() {
		os.Stdout = os.Stderr
		stderr = captureStderr(func() {
			defer func() {
				if v := recover(); v != nil && v != "exit" {
					panic(v)
				}
			}()
			if cmd == "version" || cmd == "help" {
				os.Args = []string{"dun", cmd}
				main()
				return
			}
			dispatch([]string{cmd, ""})
		})
	})
	return
}

func TestPipedCLI(t *testing.T) {
	fakeCLI(t)
	st := syncedState(t)
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm")
	old := ghLatest
	t.Cleanup(func() { ghLatest = old })
	ghLatest = func(string) string { return "" }
	runTTY = func(name string, args ...string) error {
		if name != "journalctl" || !strings.Contains(strings.Join(args, " "), "-n 100 ") {
			t.Fatal(name, args)
		}
		fmt.Println("demo journal")
		return nil
	}
	for _, cmd := range []string{"version", "help", "links", "mihomo", "start", "stop", "restart", "log", "apply", "upgrade"} {
		code, out, errout := pipedCLI(cmd, "n\n")
		wantCode, want := 0, ""
		switch cmd {
		case "version":
			want = "dun " + version + "\n"
		case "help":
			if !strings.HasPrefix(out, "dun "+version+"：Reality") || !strings.Contains(out, "dun restart|stop|start|log") || !strings.HasSuffix(out, "全部卸载\n") {
				t.Fatal(out)
			}
			want = menuOutput("", usage)
		case "links":
			b, err := os.ReadFile(linksPath)
			if err != nil || !strings.Contains(out, "vless://") {
				t.Fatal(err, out)
			}
			want = string(b)
		case "mihomo":
			want = subClash(st)
		case "log":
			want = "demo journal\n"
		case "upgrade":
			wantCode = 1
			if !strings.Contains(errout, "[错误] 拿不到 dun 的最新版本") {
				t.Fatal(errout)
			}
		case "start", "stop", "restart":
			if !strings.Contains(errout, "[成功] dun "+cmd) {
				t.Fatal(errout)
			}
		}
		if code != wantCode || out != want || strings.Contains(out+errout, "\x1b") {
			t.Fatalf("%s exit=%d stdout=%q stderr=%q", cmd, code, out, errout)
		}
	}
	if code, out, errout := pipedCLI("links", "y\n"); code != 0 || strings.Contains(out+errout, "\x1b") || !strings.Contains(out, "█") {
		t.Fatal(code, out, errout)
	}
}
