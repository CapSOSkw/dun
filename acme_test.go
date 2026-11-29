package main

import (
	"os"
	"runtime"
	"testing"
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
