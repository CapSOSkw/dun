package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"
)

func fakeCLI(t *testing.T) *applyRec {
	t.Helper()
	r := fakeApply(t)
	oldSetup, oldTTY, oldDir, oldSelf := prepareState, runTTY, logDir, selfPath
	t.Cleanup(func() { prepareState, runTTY, logDir, selfPath = oldSetup, oldTTY, oldDir, oldSelf })
	prepareState, logDir, selfPath = loadState, baseDir, baseDir+"/dun"
	runTTY = func(name string, args ...string) error {
		t.Fatalf("不该调用 %s %v", name, args)
		return nil
	}
	return r
}

// 走平台、root 和服务管理器检查后的命令分派，只拦截 die 的退出码。
func runCLI(cmd, input string) (code int, out string) {
	old := dieExit
	defer func() { dieExit = old }()
	dieExit = func(n int) { code = n; panic("exit") }
	out = menuOutput(input, func() {
		defer func() {
			if p := recover(); p != nil && p != "exit" {
				panic(p)
			}
		}()
		dispatch([]string{cmd, ""})
	})
	return
}

func syncedState(t *testing.T) *State {
	t.Helper()
	st := &State{WS: &WS{Host: "ws.example.com", Port: 443, Inner: 20001}, Disguise: Disguise{Seed: 1}}
	st.save()
	cfg, _ := sbConfig(st)
	data, _ := json.MarshalIndent(cfg, "", "  ")
	if err := os.WriteFile(sbConf, data, 0600); err != nil {
		t.Fatal(err)
	}
	return st
}

func staleWS(t *testing.T, seed uint64) *State {
	t.Helper()
	st := &State{WS: &WS{Host: "ws.example.com", Port: 443, Inner: 20001}, Disguise: Disguise{Seed: seed}}
	st.save()
	if err := os.WriteFile(sbConf, []byte("{}"), 0600); err != nil {
		t.Fatal(err)
	}
	return st
}

// 保留真实 prepareState，空机离线时也应在建目录和下载之前退出。
func TestServiceEmptyOffline(t *testing.T) {
	for _, action := range []string{"start", "restart", "stop"} {
		t.Run(action, func(t *testing.T) {
			r := fakeApply(t)
			setPaths(baseDir + "/empty")
			downloads := fakeInstall(t)
			oldSelf, oldPkg := selfPath, pkgMgr
			t.Cleanup(func() { selfPath, pkgMgr = oldSelf, oldPkg })
			selfPath, pkgMgr = baseDir+"/bin/dun", ""
			code, out := runCLI(action, "")
			if code != 1 || len(*downloads) != 0 || exists(baseDir) || len(r.cmds) != 0 ||
				!strings.Contains(out, "没有可操作的服务") {
				t.Fatalf("exit=%d downloads=%d 目录存在=%v 命令 %v：%s", code, len(*downloads), exists(baseDir), r.cmds, out)
			}
		})
	}
}

func TestServiceSyncBeforeAction(t *testing.T) {
	for _, action := range []string{"start", "restart", "stop"} {
		t.Run(action, func(t *testing.T) {
			r := fakeCLI(t)
			st := staleWS(t, 1)
			code, out := runCLI(action, "")
			n := len(r.cmds)
			if code != 0 || configStale(st) || r.writes[sbConf] != 1 || n < 4 ||
				!slices.Equal(r.cmds[n-2:], serviceCommands(initSys, action)) {
				t.Fatalf("exit=%d stale=%v 命令 %v：%s", code, configStale(st), r.cmds, out)
			}
		})
	}
}

func TestSeedRestartWarning(t *testing.T) {
	r := fakeCLI(t)
	staleWS(t, 0)
	r.fail = func(cmd string, n int) error {
		if cmd == "systemctl restart dun" && n == 1 {
			return os.ErrPermission
		}
		return nil
	}
	code, out := runCLI("", "q\n")
	st := loadState()
	if code != 0 || st.Disguise.Seed == 0 || configStale(st) || !strings.Contains(out, "请选择") ||
		!strings.Contains(out, os.ErrPermission.Error()) || r.has("systemctl restart dun") != 2 {
		t.Fatalf("exit=%d stale=%v 命令 %v：%s", code, configStale(st), r.cmds, out)
	}
}

func TestStartMigratesSeedWithoutRestart(t *testing.T) {
	r := fakeCLI(t)
	st := syncedState(t)
	st.Disguise.Seed = 0
	st.save()
	code, out := runCLI("start", "")
	if code != 0 || loadState().Disguise.Seed == 0 || !slices.Equal(r.cmds, serviceCommands(initSys, "start")) {
		t.Fatalf("exit=%d 命令 %v：%s", code, r.cmds, out)
	}
}

func TestApplyMigratesPaddingAndSeed(t *testing.T) {
	r := fakeCLI(t)
	(&State{AnyTLS: &AnyTLS{Port: 8443}, TLS: &TLSHost{Host: "n.example.com"}}).save()
	code, out := runCLI("apply", "")
	st := loadState()
	if code != 0 || st.Disguise.Seed == 0 || len(st.AnyTLS.Padding) == 0 || configStale(st) ||
		r.has("systemctl restart dun") != 1 {
		t.Fatalf("exit=%d 命令 %v：%s", code, r.cmds, out)
	}
}

func TestServiceDiagnostic(t *testing.T) {
	isolatePaths(t)
	syncedState(t)
	oldSetup, oldSys := prepareState, initSys
	t.Cleanup(func() { prepareState, initSys = oldSetup, oldSys })
	prepareState = loadState
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	for sys, name := range map[string]string{"systemd": "systemctl", "openrc": "rc-service"} {
		initSys = sys
		script := "#!/bin/sh\ncase \"$*\" in *dun-sb*|*restart*) echo '  synthetic reason  ' >&2; exit 7;; esac\n"
		if err := os.WriteFile(dir+"/"+name, []byte(script), 0755); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range []string{"start", "apply"} {
			code, out := runCLI(cmd, "")
			if code != 1 || !strings.Contains(out, "synthetic reason") || !strings.Contains(out, "exit status 7") ||
				(cmd == "start" && !strings.Contains(out, "dun start 执行成功")) {
				t.Errorf("%s %s exit=%d：%s", sys, cmd, code, out)
			}
		}
	}
}

func TestApplyRestartOnce(t *testing.T) {
	for _, stale := range []bool{true, false} {
		t.Run(fmt.Sprintf("stale=%v", stale), func(t *testing.T) {
			r := fakeCLI(t)
			if stale {
				staleWS(t, 1)
			} else {
				syncedState(t)
			}
			r.fail = func(cmd string, n int) error {
				if cmd == "systemctl restart dun" && (!stale || n == 2) {
					return os.ErrPermission
				}
				return nil
			}
			code, out := runCLI("apply", "")
			if r.has("systemctl restart dun") != 1 || (code == 0) != stale ||
				strings.Contains(out, "服务已运行") != stale || strings.Contains(out, "配置已按 dun") != stale ||
				(!stale && !strings.Contains(out, os.ErrPermission.Error())) {
				t.Fatalf("exit=%d 命令 %v：%s", code, r.cmds, out)
			}
		})
	}
}

func TestOpenRCPartialLog(t *testing.T) {
	fakeCLI(t)
	initSys = "openrc"
	bad, good := logDir+"/dun-sb.log", logDir+"/dun.log"
	if err := os.Symlink(bad, bad); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(good, nil, 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	runTTY = func(name string, args ...string) error {
		calls++
		if name != "tail" || !slices.Equal(args, []string{"-n", "100", good}) {
			t.Fatalf("%s %v", name, args)
		}
		return nil
	}
	code, out := runCLI("log", "")
	if code != 1 || calls != 1 || !strings.Contains(out, bad) || strings.Contains(out, "还没有日志") {
		t.Fatalf("exit=%d tail=%d：%s", code, calls, out)
	}
}

func TestLogBypassesSetup(t *testing.T) {
	for sys, tool := range map[string]string{"systemd": "journalctl", "openrc": "tail"} {
		for _, state := range []string{"缺失", "损坏", "正常", "过期"} {
			t.Run(sys+"/"+state, func(t *testing.T) {
				r := fakeCLI(t)
				initSys = sys
				switch state {
				case "损坏":
					if err := os.WriteFile(statePath, []byte("{"), 0600); err != nil {
						t.Fatal(err)
					}
				case "正常":
					syncedState(t)
				case "过期":
					seedState(t, &State{WS: &WS{Host: "ws.example.com"}})
				}
				if err := os.WriteFile(logDir+"/dun.log", nil, 0600); err != nil {
					t.Fatal(err)
				}
				prepareState = func() *State { t.Fatal("log 不得初始化"); return nil }
				var calls int
				runTTY = func(name string, args ...string) error {
					calls++
					if name != tool || !slices.Contains(args, "100") || slices.Contains(args, "-f") {
						t.Fatalf("%s %v", name, args)
					}
					return nil
				}
				if code, out := runCLI("log", ""); code != 0 || calls != 1 || len(r.cmds)+len(r.writes) != 0 {
					t.Fatalf("exit=%d 调用 %d 次，命令 %v，写入 %v：%s", code, calls, r.cmds, r.writes, out)
				}
			})
		}
	}
}

func TestLogFailures(t *testing.T) {
	fakeCLI(t)
	initSys = "openrc"
	if code, out := runCLI("log", ""); code != 1 || !strings.Contains(out, "还没有日志") {
		t.Fatalf("exit=%d %s", code, out)
	}
	if err := os.WriteFile(logDir+"/dun.log", nil, 0600); err != nil {
		t.Fatal(err)
	}
	for sys, tool := range map[string]string{"systemd": "journalctl", "openrc": "tail"} {
		initSys = sys
		for _, input := range []string{"", "4\n", "5\n"} {
			runTTY = func(name string, args ...string) error {
				if name != tool || slices.Contains(args, "-f") != (input == "5\n") {
					t.Fatalf("%s %v", name, args)
				}
				return os.ErrPermission
			}
			var out string
			if input == "" {
				var code int
				code, out = runCLI("log", "")
				if code != 1 {
					t.Fatalf("%s exit=%d", sys, code)
				}
			} else {
				out = menuOutput(input, serviceMenu)
			}
			if !strings.Contains(out, tool) || !strings.Contains(out, os.ErrPermission.Error()) {
				t.Fatalf("%s %q：%s", sys, input, out)
			}
		}
	}
}

func TestServiceCLI(t *testing.T) {
	for _, sys := range []string{"systemd", "openrc"} {
		for _, action := range []string{"start", "restart", "stop"} {
			for _, result := range []string{"全成功", "全失败", "混合", "空"} {
				t.Run(sys+"/"+action+"/"+result, func(t *testing.T) {
					r := fakeCLI(t)
					initSys = sys
					if result != "空" {
						syncedState(t)
					}
					r.fail = func(cmd string, _ int) error {
						if result == "全失败" || result == "混合" && strings.Contains(cmd, svcBox) {
							return os.ErrPermission
						}
						return nil
					}
					code, out := runCLI(action, "")
					if (code == 0) != (result == "全成功") {
						t.Fatalf("exit=%d %s", code, out)
					}
					if result == "空" {
						if len(r.cmds) != 0 || !strings.Contains(out, "没有可操作的服务") || strings.Contains(out, "成功") {
							t.Fatalf("%v %s", r.cmds, out)
						}
						return
					}
					if !slices.Equal(r.cmds, serviceCommands(sys, action)) {
						t.Fatalf("命令不符：%v", r.cmds)
					}
					for _, svc := range []string{svcBox, svcWeb} {
						want := svc + " " + action + " 执行成功"
						if result == "全失败" || result == "混合" && svc == svcBox {
							want = svc + " " + action + " 失败：" + os.ErrPermission.Error()
						}
						if !strings.Contains(out, want) {
							t.Fatalf("缺少 %q：%s", want, out)
						}
					}
				})
			}
		}
	}
}

func TestUpgrade(t *testing.T) {
	for _, tc := range []struct {
		stage, want   string
		rename, apply bool
	}{
		{"下载", "下载或校验失败", false, false},
		{"校验", "SHA-256", false, false},
		{"执行", "新版本跑不起来", false, false},
		{"版本", "新版本号不符", false, false},
		{"替换", "替换 dun 失败", true, false},
		{"应用", "dun apply 失败", true, true},
		{"预检", "配置检查不通过", true, true},
		{"写入", "写配置失败", true, true},
		{"迁移重启", "重启 dun 服务失败", true, true},
		{"重启", "重启 dun 服务失败", true, true},
		{"成功", "dun 已更新到 2.0.0", true, true},
	} {
		t.Run(tc.stage, func(t *testing.T) {
			r := fakeCLI(t)
			syncedState(t)
			latest, download, rename := ghLatest, dlVerified, renameSelf
			t.Cleanup(func() { ghLatest, dlVerified, renameSelf = latest, download, rename })
			ghLatest = func(string) string { return "2.0.0" }
			dlVerified = func(_, _, _, dst string, _ os.FileMode) error {
				if tc.stage == "下载" {
					return os.ErrPermission
				}
				if tc.stage == "校验" {
					return errors.New("SHA-256 不符")
				}
				return os.WriteFile(dst, nil, 0700)
			}
			check := runOut
			runOut = func(name string, args ...string) (string, error) {
				if name != selfPath+".new" {
					return check(name, args...)
				}
				if tc.stage == "执行" {
					return "", os.ErrPermission
				}
				if tc.stage == "版本" {
					return "dun 2.0.01", nil
				}
				return "dun 2.0.0", nil
			}
			var renamed, applied bool
			renameSelf = func(src, dst string) error {
				if src != selfPath+".new" || dst != selfPath {
					t.Fatalf("替换路径不符 %s %s", src, dst)
				}
				renamed = true
				if tc.stage == "替换" {
					return os.ErrPermission
				}
				return nil
			}
			runTTY = func(name string, args ...string) error {
				if !renamed || name != selfPath || !slices.Equal(args, []string{"apply"}) {
					t.Fatalf("应用命令不符 %s %v", name, args)
				}
				applied = true
				switch tc.stage {
				case "应用":
					return os.ErrPermission
				case "预检", "写入":
					if err := os.Remove(sbConf); err != nil {
						t.Fatal(err)
					}
					if tc.stage == "预检" {
						r.check = func(string) error { return os.ErrInvalid }
					} else {
						r.writeErr = func(string, int) error { return os.ErrPermission }
					}
				case "重启", "迁移重启":
					if tc.stage == "迁移重启" {
						st := loadState()
						st.Disguise.Seed = 0
						st.save()
					}
					r.fail = func(cmd string, nth int) error {
						if cmd == "systemctl restart dun" && nth == 1 {
							return os.ErrPermission
						}
						return nil
					}
				}
				code, out := runCLI("apply", "")
				fmt.Fprint(os.Stderr, out)
				if code != 0 {
					return fmt.Errorf("exit status %d", code)
				}
				return nil
			}
			for _, cmd := range []string{"upgrade", ""} {
				if cmd == "" && tc.stage != "应用" && tc.stage != "成功" {
					continue
				}
				renamed, applied = false, false
				code, out := runCLI(cmd, "20\n")
				ok := tc.stage == "成功"
				if (code == 0) != ok || renamed != tc.rename || applied != tc.apply ||
					strings.Contains(out, "已更新到") != ok || !strings.Contains(out, tc.want) ||
					(ok && r.has("systemctl restart dun") != 1) ||
					(tc.apply && !ok && !strings.Contains(out, "已替换为 2.0.0，但 dun apply 失败")) ||
					strings.Contains(out, "按回车继续") {
					t.Fatalf("%q exit=%d rename=%v apply=%v：%s", cmd, code, renamed, applied, out)
				}
				r.cmds = nil
			}
		})
	}
}
