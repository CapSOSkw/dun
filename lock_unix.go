//go:build unix

package main

import (
	"os"
	"path/filepath"
	"syscall"
)

// 手动续期（dun 命令）和服务自动续期（dun serve）可能在两个进程里同时落盘证书，用 flock 串行；进程退出时锁自动释放
func lockCert() (func(), error) {
	if err := os.MkdirAll(filepath.Dir(keyFile), 0700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(keyFile+".lock", os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() { f.Close() }, nil
}
