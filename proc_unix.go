//go:build !windows

package main

import (
	"os"
	"os/exec"
	"syscall"
	"time"
)

func detachCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	return p.Signal(syscall.Signal(0)) == nil
}

func stopPID(pid int) {
	if pid <= 0 {
		return
	}
	p, err := os.FindProcess(pid)
	if err != nil {
		return
	}
	_ = p.Signal(syscall.SIGTERM)
	for i := 0; i < 20; i++ {
		if !pidAlive(pid) {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	_ = p.Signal(syscall.SIGKILL)
}

func removeSelfBinary(exe string) error {
	return os.Remove(exe)
}
