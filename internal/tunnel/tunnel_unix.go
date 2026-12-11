//go:build !windows

package tunnel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
)

// Control sockets live in the state directory; Unix socket paths are limited
// to about 104 bytes, which the short key keeps us well within.

var pidPattern = regexp.MustCompile(`pid=(\d+)`)

func control(s Spec, op string) (string, error) {
	sock, err := s.path(".sock")
	if err != nil {
		return "", err
	}
	// The host argument is required by ssh's syntax but unused with -O.
	cmd := exec.Command(sshCommand(), "-S", sock, "-O", op, "bastion")
	cmd.Env = sshEnv()
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func check(s Spec) (Status, error) {
	sock, err := s.path(".sock")
	if err != nil {
		return Status{}, err
	}
	if _, err := os.Stat(sock); errors.Is(err, os.ErrNotExist) {
		return Status{}, nil
	}
	out, err := control(s, "check")
	if err != nil {
		return Status{}, nil
	}
	st := Status{Running: true}
	if m := pidPattern.FindStringSubmatch(out); m != nil {
		st.PID, _ = strconv.Atoi(m[1])
	}
	return st, nil
}

func start(ctx context.Context, s Spec, logPath string) error {
	sock, err := s.path(".sock")
	if err != nil {
		return err
	}
	// A socket left by a master that died would make ssh skip multiplexing.
	_ = os.Remove(sock)

	log, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer log.Close()

	args := []string{"-f", "-N", "-M", "-S", sock}
	if s.Idle > 0 {
		args = append(args, "-o", fmt.Sprintf("ControlPersist=%ds", int(s.Idle.Seconds())))
	}
	args = append(args, s.sshArgs()...)

	// ssh asks for passphrases and host key confirmation on /dev/tty, so
	// stdin isn't needed. Its output goes to the log rather than to our
	// stderr: after -f the background ssh would otherwise hold kubectl's
	// stderr open for as long as the tunnel lives.
	cmd := exec.CommandContext(ctx, sshCommand(), args...)
	cmd.Env = sshEnv()
	cmd.Stdout = log
	cmd.Stderr = log
	return cmd.Run()
}

func stop(s Spec) error {
	sock, err := s.path(".sock")
	if err != nil {
		return err
	}
	if _, err := os.Stat(sock); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if st, _ := check(s); !st.Running {
		_ = os.Remove(sock)
		return nil
	}
	if out, err := control(s, "exit"); err != nil {
		return fmt.Errorf("stopping tunnel: %v: %s", err, out)
	}
	return nil
}
