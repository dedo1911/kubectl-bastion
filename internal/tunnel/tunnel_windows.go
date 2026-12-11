//go:build windows

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
)

// Windows OpenSSH has no control master, so the tunnel is a detached ssh
// process tracked by a pid file. It can't prompt for anything: use keys
// loaded in ssh-agent.

func readPID(s Spec) (int, error) {
	p, err := s.path(".pid")
	if err != nil {
		return 0, err
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(strings.TrimSpace(string(b)))
}

func alive(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, uint32(pid))
	if err != nil {
		return false
	}
	defer windows.CloseHandle(h)
	var code uint32
	if err := windows.GetExitCodeProcess(h, &code); err != nil {
		return false
	}
	return code == 259 // STILL_ACTIVE
}

func check(s Spec) (Status, error) {
	pid, err := readPID(s)
	if err != nil || !alive(pid) {
		return Status{}, nil
	}
	return Status{Running: true, PID: pid}, nil
}

func start(ctx context.Context, s Spec, logPath string) error {
	if s.Idle > 0 {
		fmt.Fprintln(os.Stderr, "kubectl-bastion: --idle is not supported on Windows; the tunnel stays open until `kubectl bastion stop`")
	}
	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()

	args := append([]string{"-N", "-o", "BatchMode=yes"}, s.sshArgs()...)
	cmd := exec.Command(sshCommand(), args...)
	cmd.Env = sshEnv()
	cmd.Stdout = log
	cmd.Stderr = log
	cmd.SysProcAttr = &syscall.SysProcAttr{
		CreationFlags: windows.CREATE_NEW_PROCESS_GROUP | windows.DETACHED_PROCESS,
		HideWindow:    true,
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	pidPath, err := s.path(".pid")
	if err != nil {
		return err
	}
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	deadline := time.After(20 * time.Second)
	for {
		if portOpen(s.Address()) {
			_ = cmd.Process.Release()
			return nil
		}
		select {
		case err := <-done:
			_ = os.Remove(pidPath)
			if err == nil {
				err = errors.New("ssh exited")
			}
			return err
		case <-deadline:
			return errors.New("timed out waiting for the SOCKS port")
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

func stop(s Spec) error {
	pidPath, err := s.path(".pid")
	if err != nil {
		return err
	}
	pid, err := readPID(s)
	if err != nil {
		return nil
	}
	if alive(pid) {
		if p, err := os.FindProcess(pid); err == nil {
			if err := p.Kill(); err != nil {
				return fmt.Errorf("stopping tunnel: %w", err)
			}
		}
	}
	_ = os.Remove(pidPath)
	return nil
}
