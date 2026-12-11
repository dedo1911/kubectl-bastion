// Package tunnel keeps an OpenSSH dynamic (SOCKS5) forward open through one
// or more jump hosts.
//
// Each tunnel is identified by its Spec. On Unix it runs as an OpenSSH control
// master, so its state can be checked and stopped with `ssh -O`. On Windows,
// where OpenSSH has no control master, it is a detached ssh process tracked
// by a pid file.
package tunnel

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gofrs/flock"
)

// Spec describes one SSH tunnel.
type Spec struct {
	// Jump lists the SSH hosts to go through, in order. The last one is where
	// the SOCKS proxy connects from; the others are ProxyJump hops. Each entry
	// uses ssh's own syntax ([user@]host[:port] or a Host alias from
	// ~/.ssh/config).
	Jump []string
	// Port is the local port of the SOCKS5 proxy, bound to 127.0.0.1.
	Port int
	// SSHOptions are extra `-o Key=Value` options for ssh.
	SSHOptions []string
	// Idle stops the tunnel after this long without kubectl calls. Zero keeps
	// it open until Stop is called or the connection drops.
	Idle time.Duration
}

var (
	hopPattern    = regexp.MustCompile(`^[A-Za-z0-9_.@%:\[\]-]+$`)
	optionPattern = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9]*=\S.*$`)
)

// ParseJump splits ssh -J style lists ("a,b") from one or more flag values
// into hops.
func ParseJump(values []string) []string {
	var hops []string
	for _, v := range values {
		for h := range strings.SplitSeq(v, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hops = append(hops, h)
			}
		}
	}
	return hops
}

// Validate checks that the spec can be turned into a safe ssh command line.
func (s Spec) Validate() error {
	if len(s.Jump) == 0 {
		return errors.New("at least one jump host is required")
	}
	for _, h := range s.Jump {
		if strings.HasPrefix(h, "-") || !hopPattern.MatchString(h) {
			return fmt.Errorf("invalid jump host %q", h)
		}
	}
	if s.Port < 1 || s.Port > 65535 {
		return fmt.Errorf("invalid local port %d", s.Port)
	}
	for _, o := range s.SSHOptions {
		if !optionPattern.MatchString(o) {
			return fmt.Errorf("invalid ssh option %q: use Key=Value", o)
		}
	}
	if s.Idle < 0 {
		return errors.New("idle timeout can't be negative")
	}
	return nil
}

// Address is the local address of the SOCKS5 proxy.
func (s Spec) Address() string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(s.Port))
}

// ProxyURL is the value for a kubeconfig cluster's proxy-url.
func (s Spec) ProxyURL() string {
	return "socks5://" + s.Address()
}

// Key identifies the tunnel. Specs with the same hops, port and options share
// one ssh process.
func (s Spec) Key() string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%d\x00%s", strings.Join(s.Jump, ","), s.Port, strings.Join(s.SSHOptions, "\x00"))
	return hex.EncodeToString(h.Sum(nil))[:12]
}

// Route describes the hops for humans, e.g. "a → b".
func (s Spec) Route() string {
	return strings.Join(s.Jump, " → ")
}

// sshArgs builds the ssh options shared by every platform. User options come
// first because ssh keeps the first value it sees for an option.
func (s Spec) sshArgs() []string {
	var args []string
	for _, o := range s.SSHOptions {
		args = append(args, "-o", o)
	}
	args = append(args,
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ServerAliveInterval=30",
		"-o", "ServerAliveCountMax=3",
		"-o", "ConnectTimeout=15",
	)
	if n := len(s.Jump); n > 1 {
		args = append(args, "-J", strings.Join(s.Jump[:n-1], ","))
	}
	return append(args, "-D", s.Address(), s.Jump[len(s.Jump)-1])
}

// Dir is where tunnel state (control sockets, logs, locks) is kept.
func Dir() (string, error) {
	if d := os.Getenv("KUBECTL_BASTION_STATE_DIR"); d != "" {
		return d, os.MkdirAll(d, 0o700)
	}
	base, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	d := filepath.Join(base, "kubectl-bastion")
	return d, os.MkdirAll(d, 0o700)
}

func (s Spec) path(ext string) (string, error) {
	d, err := Dir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, s.Key()+ext), nil
}

// Status reports whether the tunnel is up.
type Status struct {
	Running bool
	PID     int
}

// Check reports whether the tunnel is running and its proxy port accepts
// connections.
func Check(s Spec) (Status, error) {
	if err := s.Validate(); err != nil {
		return Status{}, err
	}
	st, err := check(s)
	if err != nil || !st.Running {
		return st, err
	}
	if !portOpen(s.Address()) {
		return Status{PID: st.PID}, nil
	}
	return st, nil
}

// Ensure starts the tunnel unless it's already running. ssh's own prompts
// (passphrases, host keys) go to the terminal; its errors are written to
// stderr if it fails.
func Ensure(ctx context.Context, s Spec, stderr io.Writer) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if st, err := Check(s); err == nil && st.Running {
		return nil
	}

	lockPath, err := s.path(".lock")
	if err != nil {
		return err
	}
	lock := flock.New(lockPath)
	lockCtx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	ok, err := lock.TryLockContext(lockCtx, 100*time.Millisecond)
	if err != nil || !ok {
		return fmt.Errorf("waiting for the tunnel lock %s: %w", lockPath, errors.Join(err, lockCtx.Err()))
	}
	defer func() { _ = lock.Unlock() }()

	// Another kubectl may have started it while we waited for the lock.
	if st, err := Check(s); err == nil && st.Running {
		return nil
	}
	// A master that's alive but whose port is closed is of no use.
	_ = stop(s)

	logPath, err := s.path(".log")
	if err != nil {
		return err
	}
	if err := start(ctx, s, logPath); err != nil {
		if log, rerr := os.ReadFile(logPath); rerr == nil && len(strings.TrimSpace(string(log))) > 0 {
			fmt.Fprintf(stderr, "kubectl-bastion: ssh output:\n%s", log)
		}
		return fmt.Errorf("starting SSH tunnel via %s: %w", s.Route(), err)
	}
	if err := waitPort(ctx, s.Address(), 10*time.Second); err != nil {
		return fmt.Errorf("SSH tunnel via %s started but %s doesn't accept connections: %w", s.Route(), s.Address(), err)
	}
	return nil
}

// Stop closes the tunnel. Stopping a tunnel that isn't running is not an
// error.
func Stop(s Spec) error {
	if err := s.Validate(); err != nil {
		return err
	}
	return stop(s)
}

func portOpen(addr string) bool {
	c, err := net.DialTimeout("tcp", addr, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

func waitPort(ctx context.Context, addr string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if portOpen(addr) {
			return nil
		}
		if time.Now().After(deadline) {
			return errors.New("timed out")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// sshEnv is the environment for ssh: ours, minus the variables that carry
// credentials, since the ssh process outlives this command.
func sshEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if name == "KUBECTL_BASTION_ORIGINAL" || name == "KUBERNETES_EXEC_INFO" {
			continue
		}
		env = append(env, kv)
	}
	return env
}

// sshCommand is the ssh binary to run; KUBECTL_BASTION_SSH overrides it.
func sshCommand() string {
	if c := os.Getenv("KUBECTL_BASTION_SSH"); c != "" {
		return c
	}
	return "ssh"
}
