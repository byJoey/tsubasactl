//go:build windows

package main

import (
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const createNewProcessGroup = 0x00000200

func detachCmd(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: createNewProcessGroup,
		HideWindow:    true,
	}
}

func pidAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	out, err := exec.Command("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/NH").CombinedOutput()
	if err != nil {
		return false
	}
	return strings.Contains(string(out), strconv.Itoa(pid))
}

func stopPID(pid int) {
	if pid <= 0 {
		return
	}
	_ = exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/T").Run()
	for i := 0; i < 15; i++ {
		if !pidAlive(pid) {
			return
		}
		time.Sleep(150 * time.Millisecond)
	}
	if p, err := os.FindProcess(pid); err == nil {
		_ = p.Kill()
	}
}

func removeSelfBinary(exe string) error {
	if err := os.Remove(exe); err == nil {
		return nil
	}
	// Windows 不允许删除运行中的自身 exe，延时后台删；路径通过环境变量传入避免引号转义问题
	cmd := exec.Command("cmd", "/C", `ping 127.0.0.1 -n 2 >NUL & del /F /Q "%TSUBASA_SELF%"`)
	cmd.Env = append(os.Environ(), "TSUBASA_SELF="+exe)
	detachCmd(cmd)
	return cmd.Start()
}
