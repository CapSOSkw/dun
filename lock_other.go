//go:build !unix

package main

import "sync"

var certMu sync.Mutex

// 只发布 Linux 版；其他系统只用来本地开发和跑测试，进程内互斥就够了
func lockCert() (func(), error) {
	certMu.Lock()
	return certMu.Unlock, nil
}
