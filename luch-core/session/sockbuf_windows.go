//go:build windows

package session

import "syscall"

func bufSizes(fd uintptr) (rcv, snd int) {
	rcv, _ = syscall.GetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	snd, _ = syscall.GetsockoptInt(syscall.Handle(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF)
	return
}
