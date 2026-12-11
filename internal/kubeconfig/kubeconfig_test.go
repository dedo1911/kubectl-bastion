package kubeconfig

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dedo1911/kubectl-bastion/internal/tunnel"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

const sample = `apiVersion: v1
kind: Config
current-context: prod
clusters:
- name: prod
  cluster:
    server: https://10.0.0.10:6443
- name: dev
  cluster:
    server: https://10.1.0.10:6443
users:
- name: prod-admin
  user:
    token: secret-token
    as: someone
- name: dev-admin
  user:
    exec:
      apiVersion: client.authentication.k8s.io/v1beta1
      command: kubectl-example
      args: [get-token, --cluster, "42"]
      interactiveMode: Never
      provideClusterInfo: true
contexts:
- name: prod
  context: {cluster: prod, user: prod-admin}
- name: dev
  context: {cluster: dev, user: dev-admin}
`

func writeSample(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "config")
	if err := os.WriteFile(p, []byte(sample), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func load(t *testing.T, path string) *Kubeconfig {
	t.Helper()
	kc, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return kc
}

var spec = tunnel.Spec{Jump: []string{"ops@gw", "10.0.0.5"}, Port: 31080, Idle: time.Hour}

func TestWrapTokenUserRoundTrip(t *testing.T) {
	path := writeSample(t)
	kc := load(t, path)
	if err := kc.Wrap("", spec, Options{Refresh: DefaultRefresh}); err != nil {
		t.Fatal(err)
	}
	if err := kc.Save(); err != nil {
		t.Fatal(err)
	}

	kc = load(t, path)
	if got := kc.Config.Clusters["prod"].ProxyURL; got != "socks5://127.0.0.1:31080" {
		t.Fatalf("proxy-url = %q", got)
	}
	u := kc.Config.AuthInfos["prod-admin"]
	if !IsWrapped(u) {
		t.Fatalf("user not wrapped: %+v", u)
	}
	if u.Token != "" {
		t.Fatal("token must move out of the user entry, or kubectl would skip the exec plugin")
	}
	if u.Impersonate != "someone" {
		t.Fatal("non-credential settings must be kept")
	}
	if u.Exec.APIVersion != "client.authentication.k8s.io/v1" || u.Exec.InteractiveMode != clientcmdapi.IfAvailableExecInteractiveMode {
		t.Fatalf("unexpected exec settings: %+v", u.Exec)
	}
	if raw, _ := os.ReadFile(path); strings.Contains(string(raw), "secret-token") {
		t.Fatal("the token must not appear in clear in the kubeconfig")
	}
	gotSpec, refresh, err := ParseArgs(u.Exec.Args)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(gotSpec.Jump, spec.Jump) || gotSpec.Port != spec.Port || gotSpec.Idle != spec.Idle || refresh != DefaultRefresh {
		t.Fatalf("args don't round-trip: %+v %v", gotSpec, refresh)
	}
	entries := kc.Entries()
	if len(entries) != 1 || entries[0].Context != "prod" {
		t.Fatalf("Entries = %+v", entries)
	}
	if kc.PortFor(tunnel.Spec{Jump: spec.Jump}) != spec.Port {
		t.Fatal("PortFor should reuse the port of the same hops")
	}

	if _, err := kc.Unwrap("prod"); err != nil {
		t.Fatal(err)
	}
	if err := kc.Save(); err != nil {
		t.Fatal(err)
	}
	kc = load(t, path)
	u = kc.Config.AuthInfos["prod-admin"]
	if u.Token != "secret-token" || u.Exec != nil || u.Impersonate != "someone" {
		t.Fatalf("user not restored: %+v", u)
	}
	if kc.Config.Clusters["prod"].ProxyURL != "" {
		t.Fatal("proxy-url not removed")
	}
}

func TestWrapExecUserKeepsAPIVersion(t *testing.T) {
	kc := load(t, writeSample(t))
	if err := kc.Wrap("dev", spec, Options{Refresh: DefaultRefresh}); err != nil {
		t.Fatal(err)
	}
	e := kc.Config.AuthInfos["dev-admin"].Exec
	if e.APIVersion != "client.authentication.k8s.io/v1beta1" || !e.ProvideClusterInfo {
		t.Fatalf("exec settings not carried over: %+v", e)
	}
	orig, err := decodeOriginal(e)
	if err != nil {
		t.Fatal(err)
	}
	if orig.Exec.Command != "kubectl-example" || !slices.Equal(orig.Exec.Args, []string{"get-token", "--cluster", "42"}) {
		t.Fatalf("original exec lost: %+v", orig.Exec)
	}
}

func TestRewrapKeepsOriginal(t *testing.T) {
	kc := load(t, writeSample(t))
	if err := kc.Wrap("prod", spec, Options{Refresh: DefaultRefresh}); err != nil {
		t.Fatal(err)
	}
	other := tunnel.Spec{Jump: []string{"elsewhere"}, Port: 32000}
	if err := kc.Wrap("prod", other, Options{Refresh: 0}); err != nil {
		t.Fatalf("re-adding should update the tunnel: %v", err)
	}
	u := kc.Config.AuthInfos["prod-admin"]
	orig, err := decodeOriginal(u.Exec)
	if err != nil || orig.Token != "secret-token" {
		t.Fatalf("original credentials lost: %+v %v", orig, err)
	}
	if kc.Config.Clusters["prod"].ProxyURL != other.ProxyURL() {
		t.Fatal("proxy-url not updated")
	}
	if _, refresh, _ := ParseArgs(u.Exec.Args); refresh != 0 {
		t.Fatalf("refresh = %v, want 0", refresh)
	}
}

func TestWrapRefusals(t *testing.T) {
	kc := load(t, writeSample(t))
	kc.Config.Contexts["prod-2"] = &clientcmdapi.Context{Cluster: "prod", AuthInfo: "other"}
	if err := kc.Wrap("prod", spec, Options{}); err == nil || !strings.Contains(err.Error(), "prod-2") {
		t.Fatalf("shared cluster should be refused, got %v", err)
	}
	if err := kc.Wrap("prod", spec, Options{AllowShared: true}); err != nil {
		t.Fatalf("--allow-shared should accept it: %v", err)
	}

	kc = load(t, writeSample(t))
	kc.Config.Clusters["dev"].ProxyURL = "http://corp-proxy:3128"
	if err := kc.Wrap("dev", spec, Options{}); err == nil {
		t.Fatal("an existing proxy-url should be refused")
	}

	kc = load(t, writeSample(t))
	kc.Config.AuthInfos["prod-admin"] = &clientcmdapi.AuthInfo{Username: "u", Password: "p"}
	if err := kc.Wrap("prod", spec, Options{}); err == nil {
		t.Fatal("basic auth should be refused")
	}

	if _, err := kc.Unwrap("dev"); err == nil {
		t.Fatal("unwrapping a plain context should fail")
	}
}

func TestParseArgsRejectsGarbage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"get-token"},
		{"credential", "--port", "1"},
		{"credential", "--jump", "-oProxyCommand=x", "--port", "1"},
		{"credential", "--jump", "a", "--port", "1", "--bogus"},
	} {
		if _, _, err := ParseArgs(args); err == nil {
			t.Errorf("ParseArgs(%q) should fail", args)
		}
	}
}
