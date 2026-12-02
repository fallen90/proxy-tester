//go:build windows

package probe

import "syscall"

func setTCPNoDelay(fd uintptr) {
	_ = syscall.SetsockoptInt(syscall.Handle(fd), syscall.IPPROTO_TCP, syscall.TCP_NODELAY, 1)
}
