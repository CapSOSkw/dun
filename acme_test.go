package main

import (
	"bufio"
	"io"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"
)

func TestSaveCert(t *testing.T) {
	isolatePaths(t)
	if err := saveCert([]byte("CHAIN"), []byte("KEY")); err != nil {
		t.Fatal(err)
	}
	for _, f := range []struct {
		path, want string
		mode       os.FileMode
	}{{keyFile, "KEY", 0600}, {certFile, "CHAIN", 0644}} {
		b, err := os.ReadFile(f.path)
		if err != nil || string(b) != f.want {
			t.Fatalf("%s 内容不对: %q %v", f.path, b, err)
		}
		// Windows 上权限位不可靠，只在其他系统上查
		if runtime.GOOS != "windows" {
			if fi, _ := os.Stat(f.path); fi.Mode().Perm() != f.mode {
				t.Fatalf("%s 权限是 %v，应为 %v", f.path, fi.Mode().Perm(), f.mode)
			}
		}
	}
}

// 证书路径被一个目录占着，写证书必失败
func blockCertFile(t *testing.T) {
	t.Helper()
	if err := os.MkdirAll(certFile, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile+"/x", nil, 0600); err != nil {
		t.Fatal(err)
	}
}

func TestSaveCertRestoresOldKey(t *testing.T) {
	isolatePaths(t)
	if err := writeFileAtomic(keyFile, []byte("OLD"), 0600); err != nil {
		t.Fatal(err)
	}
	blockCertFile(t)
	if err := saveCert([]byte("CHAIN"), []byte("NEW")); err == nil {
		t.Fatal("写证书失败却没报错")
	}
	if b, err := os.ReadFile(keyFile); err != nil || string(b) != "OLD" {
		t.Fatalf("私钥没还原: %q %v", b, err)
	}
}

func TestSaveCertNoOrphanKey(t *testing.T) {
	isolatePaths(t)
	blockCertFile(t)
	if err := saveCert([]byte("CHAIN"), []byte("NEW")); err == nil {
		t.Fatal("写证书失败却没报错")
	}
	if _, err := os.Lstat(keyFile); !os.IsNotExist(err) {
		t.Fatalf("留下了孤立私钥: %v", err)
	}
}

// 子进程里的成功写入者 B：拿到证书锁后报 locked，等父进程关掉 stdin，再存好 B_KEY + B_CERT 后退出
func TestCertLockHelper(t *testing.T) {
	dir := os.Getenv("DUN_CERT_LOCK_DIR")
	if dir == "" {
		return // 只在父测试拉起的子进程里干活
	}
	setPaths(dir)
	unlock, err := lockCert()
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()
	os.Stdout.WriteString("locked\n")
	io.ReadAll(os.Stdin)
	if err := writeFileAtomic(keyFile, []byte("B_KEY"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := writeFileAtomic(certFile, []byte("B_CERT"), 0644); err != nil {
		t.Fatal(err)
	}
}

// 另一进程 B 正在存证书时，写证书会失败的 A 必须等 B 存完再读旧私钥，还原的就是 B_KEY，不会盖回旧私钥或删掉 B 的私钥
func TestSaveCertLocksAcrossProcesses(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows 上 lockCert 只做进程内互斥（只发布 Linux 版），跨进程串行只在 unix 上测")
	}
	for _, hadOld := range []bool{true, false} {
		t.Run(map[bool]string{true: "有旧私钥", false: "无旧私钥"}[hadOld], func(t *testing.T) {
			dir := isolatePaths(t)
			bCert := certFile // 子进程 B 写这里
			if hadOld {
				if err := writeFileAtomic(keyFile, []byte("OLD"), 0600); err != nil {
					t.Fatal(err)
				}
			}
			certFile = dir + "/a/fullchain.pem" // 只在本进程（A）里堵住证书路径，私钥和锁跟 B 共用
			blockCertFile(t)

			cmd := exec.Command(os.Args[0], "-test.run=^TestCertLockHelper$")
			cmd.Env = append(os.Environ(), "DUN_CERT_LOCK_DIR="+dir)
			cmd.Stderr = os.Stderr
			in, err := cmd.StdinPipe()
			if err != nil {
				t.Fatal(err)
			}
			out, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			r := bufio.NewReader(out)
			if line, err := r.ReadString('\n'); line != "locked\n" {
				in.Close()
				cmd.Wait()
				t.Fatalf("子进程没拿到锁: %q %v", line, err)
			}

			done := make(chan error, 1)
			go func() { done <- saveCert([]byte("CHAIN"), []byte("NEW")) }()
			select {
			case err := <-done:
				t.Errorf("B 持锁时 A 没等就返回了: %v", err)
				done <- err // 放回去，下面照样查最终的私钥和证书
			case <-time.After(300 * time.Millisecond):
			}
			b, err := os.ReadFile(keyFile)
			if hadOld && string(b) != "OLD" || !hadOld && !os.IsNotExist(err) {
				t.Errorf("B 持锁时 A 动了私钥: %q %v", b, err)
			}

			in.Close()
			io.Copy(io.Discard, r)
			if err := cmd.Wait(); err != nil {
				t.Fatalf("子进程 B 失败: %v", err)
			}
			select {
			case err := <-done:
				if err == nil {
					t.Fatal("A 写证书失败却没报错")
				}
			case <-time.After(10 * time.Second):
				t.Fatal("B 放锁后 A 还没返回")
			}
			for path, want := range map[string]string{keyFile: "B_KEY", bCert: "B_CERT"} {
				if b, err := os.ReadFile(path); err != nil || string(b) != want {
					t.Fatalf("%s 应为 %s，实际 %q %v", path, want, b, err)
				}
			}
		})
	}
}
