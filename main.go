package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	mrand "math/rand/v2"
	"net/http"
	"os"
	"runtime"
	"strings"
	"time"
)

var version = "dev"

func usage() {
	fmt.Printf(`dun %s：Reality 偷自己 / AnyTLS / CF WS / Hysteria2 / TUIC v5 / Argo 隧道 一键节点
  dun                          打开管理菜单
  dun install <reality|anytls|ws|all|hy2|tuic|argo>
  dun remove  <reality|anytls|ws|hy2|tuic|argo>
  dun links                    查看订阅和链接
  dun mihomo                   输出 mihomo / Clash 配置
  dun cfip                     立即刷新优选 IP
  dun restart|stop|start|log
  dun update                   更新内核（sing-box，装了 Argo 还有 Xray、cloudflared）
  dun upgrade                  更新 dun 自己
  dun renew                    立即续期证书（平时会自动续）
  dun bbr                      开启 BBR
  dun syncip                   IP 变了以后同步解析
  dun rehost                   更换节点域名（证书一起换）
  dun uninstall                全部卸载
`, version)
}

func download(u, dst string, mode os.FileMode) error {
	resp, err := (&http.Client{Timeout: 5 * time.Minute}).Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	_, err = io.Copy(f, resp.Body)
	f.Close()
	return err
}

// GitHub 给 Release 里每个文件都附了 SHA-256（API 里的 digest 字段）
func ghDigest(repo, tag, name string) (string, error) {
	req, _ := http.NewRequest("GET", "https://api.github.com/repos/"+repo+"/releases/tags/"+tag, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("GitHub API 返回 HTTP %d", resp.StatusCode)
	}
	var r struct {
		Assets []struct{ Name, Digest string }
	}
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return "", err
	}
	for _, a := range r.Assets {
		if a.Name == name && strings.HasPrefix(a.Digest, "sha256:") {
			return strings.TrimPrefix(a.Digest, "sha256:"), nil
		}
	}
	return "", fmt.Errorf("%s 的 Release %s 里没有 %s 的校验值", repo, tag, name)
}

func fileSHA256(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// 下载 Release 里的一个文件，核对官方 SHA-256；对不上就删掉，不往下装
func downloadVerified(repo, tag, name, dst string, mode os.FileMode) error {
	want, err := ghDigest(repo, tag, name)
	if err != nil {
		return fmt.Errorf("拿不到官方校验值，为安全起见没装：%v", err)
	}
	if err := download("https://github.com/"+repo+"/releases/download/"+tag+"/"+name, dst, mode); err != nil {
		os.Remove(dst)
		return err
	}
	if got, err := fileSHA256(dst); err != nil || got != want {
		os.Remove(dst)
		return fmt.Errorf("%s 的 SHA-256 和官方的对不上，可能没下完整或被篡改，没装", name)
	}
	return nil
}

// 把自己装到 /usr/local/bin/dun；先写临时文件再改名，正在运行的服务不受影响
func installSelf() {
	exe, err := os.Executable()
	if err != nil || exe == selfPath {
		return
	}
	src, err := os.Open(exe)
	if err != nil {
		return
	}
	defer src.Close()
	dst, err := os.OpenFile(selfPath+".new", os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
	if err != nil {
		return
	}
	io.Copy(dst, src)
	dst.Close()
	os.Rename(selfPath+".new", selfPath)
}

// 安装、联网等准备工作，测试里换成临时目录里的状态。
var prepareState = func() *State {
	os.MkdirAll(baseDir, 0700)
	os.Chmod(baseDir, 0700)
	ensureCA()
	installSelf()
	st := loadState()
	if !exists(sbBin) {
		sbInstall("")
	}
	if !servicesWritten() {
		writeServices()
	}
	if st.Argo != nil {
		ensureArgoBins(!st.Argo.External)
	}
	if st.IP4 == "" && st.IP6 == "" {
		detectIP(st)
	}
	return st
}

func firstSetup(cmd string) *State {
	if (cmd == "start" || cmd == "restart" || cmd == "stop") && !loadState().installed() {
		die("没有可操作的服务")
	}
	st := prepareState()
	newSeed := st.Disguise.Seed == 0
	if newSeed {
		st.Disguise.Seed = mrand.Uint64() | 1
	}
	// 老版本装的 AnyTLS 用的是官方默认填充，补一份随机的
	if st.AnyTLS != nil && len(st.AnyTLS.Padding) == 0 {
		st.AnyTLS.Padding = randPadding()
		applyAll(st) // 一起保存新种子
		ok("AnyTLS 已换成随机填充方案，密码不变")
		return st
	}
	if newSeed {
		st.save()
		if st.installed() && cmd != "apply" && cmd != "start" {
			if err := svcDo("restart", svcWeb); err != nil {
				warn("重启 dun 服务失败：%v", err)
			}
		}
	}
	if configStale(st) {
		applyAll(st)
		ok("配置已按 dun %s 更新", version)
	} else if cmd == "apply" && st.installed() { // 配置没变，才需要单独重启以加载新版本
		if err := svcDo("restart", svcWeb); err != nil {
			die("重启 dun 服务失败：%v", err)
		}
	}
	return st
}

// 升级 dun 以后配置格式可能变了，和按新版本生成的对不上就要重新应用
func configStale(st *State) bool {
	if cfg, n := sbConfig(st); n > 0 {
		want, _ := json.MarshalIndent(cfg, "", "  ")
		if cur, _ := os.ReadFile(sbConf); !bytes.Equal(cur, want) {
			return true
		}
	}
	if st.Argo != nil {
		want, _ := json.MarshalIndent(xrayConfig(st), "", "  ")
		if cur, _ := os.ReadFile(xrayConf); !bytes.Equal(cur, want) {
			return true
		}
	}
	return false
}

func main() {
	args := append(os.Args[1:], "", "")
	switch args[0] {
	case "version", "-v", "--version":
		fmt.Println("dun", version)
		return
	case "help", "-h", "--help":
		usage()
		return
	case "serve":
		serve()
		return
	case "tunnel": // dun-argo 服务用
		runTunnel()
		return
	}
	if runtime.GOOS != "linux" {
		die("只支持 Linux")
	}
	if os.Geteuid() != 0 {
		die("请用 root 运行")
	}
	initTTY()
	detectOS()
	if initSys == "" {
		die("没找到 systemd 或 OpenRC，这个系统用不了")
	}
	dispatch(args)
}

// 一起安装时只比较操作前后的地址，忽略中间临时启用的 Reality 订阅。
func installAndShow(st *State, protocol string) {
	oldBase := subBase(st)
	switch protocol {
	case "reality":
		installReality(st)
	case "anytls":
		installAnyTLS(st)
	case "ws":
		installWS(st)
	case "hy2":
		installHy2(st)
	case "tuic":
		installTUIC(st)
	case "argo":
		installArgo(st)
	case "all":
		installReality(st)
		installAnyTLS(st)
		installWS(st)
	default:
		usage()
		os.Exit(1)
	}
	noticeSubChange(oldBase, subBase(st), true)
	showLinks(st)
}

func dispatch(args []string) {
	if args[0] == "log" { // 排错时不能先读状态、装内核或同步配置
		if err := svcLog(100, false); err != nil {
			die("%v", err)
		}
		return
	}
	st := firstSetup(args[0])
	switch args[0] {
	case "":
		menu(st)
	case "apply": // 升级后的配置同步和重启已在 firstSetup 里完成
		return
	case "restart", "stop", "start":
		if err := manageServices(args[0]); err != nil {
			die("%v", err)
		}
	case "install":
		installAndShow(st, args[1])
	case "remove":
		switch args[1] {
		case "reality":
			removeReality(st)
		case "anytls":
			removeAnyTLS(st)
		case "ws":
			removeWS(st)
		case "hy2":
			removeHy2(st)
		case "tuic":
			removeTUIC(st)
		case "argo":
			removeArgo(st)
		default:
			usage()
			os.Exit(1)
		}
	case "links":
		showLinks(st)
	case "mihomo":
		showMihomo(st)
	case "cfip":
		if n, err := refreshWetest(st); err != nil {
			die("刷新失败: %v", err)
		} else {
			ok("拉到 %d 个优选 IP", n)
		}
	case "update":
		updateCore(st)
	case "upgrade":
		if _, err := updateSelf(); err != nil {
			die("%v", err)
		}
	case "renew":
		if st.TLS == nil || st.Zone == nil {
			die("没有用到证书的协议")
		}
		info("重新申请 %s 的证书", st.TLS.Host)
		if err := issueCert(st, cfLogin()); err != nil {
			die("续期失败：%v", err)
		}
		for _, s := range renewRestarts(st) {
			svcDo("restart", s)
		}
		exp, _ := certExpiry()
		ok("证书已更新，到期时间 %s", exp.Local().Format("2006-01-02"))
	case "bbr":
		enableBBR()
	case "syncip":
		syncIP(st)
	case "rehost":
		changeNodeHost(st, false)
	case "uninstall":
		uninstallAll(st)
	default:
		usage()
		os.Exit(1)
	}
}
