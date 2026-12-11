package tunnel

import (
	"slices"
	"testing"
)

func TestParseJump(t *testing.T) {
	got := ParseJump([]string{"a, user@b:2222", "c", ""})
	want := []string{"a", "user@b:2222", "c"}
	if !slices.Equal(got, want) {
		t.Fatalf("ParseJump = %v, want %v", got, want)
	}
}

func TestValidate(t *testing.T) {
	ok := Spec{Jump: []string{"ops@bastion.example.com:2222", "[fd00::1]:22"}, Port: 1080, SSHOptions: []string{"IdentityFile=~/.ssh/id"}}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid spec rejected: %v", err)
	}
	bad := map[string]Spec{
		"no hops":          {Port: 1080},
		"option injection": {Jump: []string{"-oProxyCommand=sh"}, Port: 1080},
		"whitespace":       {Jump: []string{"a b"}, Port: 1080},
		"port":             {Jump: []string{"a"}, Port: 70000},
		"bad option":       {Jump: []string{"a"}, Port: 1080, SSHOptions: []string{"-v"}},
		"negative idle":    {Jump: []string{"a"}, Port: 1080, Idle: -1},
	}
	for name, s := range bad {
		if err := s.Validate(); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

func TestSSHArgs(t *testing.T) {
	s := Spec{Jump: []string{"a", "b", "c"}, Port: 1080, SSHOptions: []string{"ConnectTimeout=5"}}
	got := s.sshArgs()
	want := []string{
		"-o", "ConnectTimeout=5",
		"-o", "ExitOnForwardFailure=yes",
		"-o", "ServerAliveInterval=30",
		"-o", "ServerAliveCountMax=3",
		"-o", "ConnectTimeout=15",
		"-J", "a,b",
		"-D", "127.0.0.1:1080", "c",
	}
	if !slices.Equal(got, want) {
		t.Fatalf("sshArgs =\n%v\nwant\n%v", got, want)
	}
	if got := (Spec{Jump: []string{"only"}, Port: 1}).sshArgs(); slices.Contains(got, "-J") {
		t.Fatalf("single hop must not use -J: %v", got)
	}
}

func TestKey(t *testing.T) {
	a := Spec{Jump: []string{"a"}, Port: 1080}
	if a.Key() != (Spec{Jump: []string{"a"}, Port: 1080, Idle: 5}).Key() {
		t.Error("idle must not change the key")
	}
	if a.Key() == (Spec{Jump: []string{"a"}, Port: 1081}).Key() {
		t.Error("port must change the key")
	}
	if a.Key() == (Spec{Jump: []string{"a"}, Port: 1080, SSHOptions: []string{"User=x"}}).Key() {
		t.Error("ssh options must change the key")
	}
	if got := a.ProxyURL(); got != "socks5://127.0.0.1:1080" {
		t.Errorf("ProxyURL = %s", got)
	}
}
