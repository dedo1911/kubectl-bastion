// Package kubeconfig puts kubeconfig contexts behind an SSH bastion and takes
// them out again.
//
// A context behind a bastion has:
//
//   - proxy-url: socks5://127.0.0.1:<port> on its cluster, so client-go sends
//     every request through the tunnel's SOCKS5 proxy;
//   - an exec credential plugin on its user that runs `kubectl-bastion
//     credential`. kubectl calls it before its first request, which is when
//     the tunnel gets started if it isn't running. The plugin then returns the
//     user's original credentials, which are kept, encoded, in the exec env.
package kubeconfig

import (
	"encoding/base64"
	"errors"
	"flag"
	"fmt"
	"io"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/dedo1911/kubectl-bastion/internal/tunnel"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

const (
	// Command is the exec plugin command written into kubeconfigs.
	Command = "kubectl-bastion"
	// EnvOriginal carries the user's original kubeconfig entry.
	EnvOriginal = "KUBECTL_BASTION_ORIGINAL"
	// DefaultRefresh is how long credentials returned by the plugin stay
	// valid, so long-running clients call it again (and revive a dropped
	// tunnel) at least this often.
	DefaultRefresh = 5 * time.Minute

	installHint = "kubectl-bastion opens the SSH tunnel to this cluster and must be on your PATH:\n" +
		"  go install github.com/dedo1911/kubectl-bastion/cmd/kubectl-bastion@latest"
	originalKey = "original"
)

// Kubeconfig is a loaded, possibly merged, kubeconfig.
type Kubeconfig struct {
	rules  *clientcmd.ClientConfigLoadingRules
	Config *clientcmdapi.Config
}

// Load reads the kubeconfig the way kubectl does: explicitPath if given,
// otherwise $KUBECONFIG, otherwise ~/.kube/config.
func Load(explicitPath string) (*Kubeconfig, error) {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	rules.ExplicitPath = explicitPath
	cfg, err := rules.Load()
	if err != nil {
		return nil, err
	}
	return &Kubeconfig{rules: rules, Config: cfg}, nil
}

// Save writes the changed entries back to the files they came from.
func (k *Kubeconfig) Save() error {
	return clientcmd.ModifyConfig(k.rules, *k.Config, true)
}

// ResolveContext returns name, or the current context when name is empty.
func (k *Kubeconfig) ResolveContext(name string) (string, *clientcmdapi.Context, error) {
	if name == "" {
		name = k.Config.CurrentContext
		if name == "" {
			return "", nil, errors.New("no context given and no current-context set")
		}
	}
	ctx, ok := k.Config.Contexts[name]
	if !ok {
		return "", nil, fmt.Errorf("context %q not found", name)
	}
	return name, ctx, nil
}

// Options are the settings of the exec plugin besides the tunnel.
type Options struct {
	Refresh     time.Duration
	AllowShared bool
}

// Wrap puts the context behind the tunnel described by spec. A context that
// is already behind a bastion gets the new tunnel settings and keeps its
// original credentials.
func (k *Kubeconfig) Wrap(contextName string, spec tunnel.Spec, opts Options) error {
	if err := spec.Validate(); err != nil {
		return err
	}
	name, ctx, err := k.ResolveContext(contextName)
	if err != nil {
		return err
	}
	cluster, ok := k.Config.Clusters[ctx.Cluster]
	if !ok {
		return fmt.Errorf("context %q uses cluster %q, which isn't in the kubeconfig", name, ctx.Cluster)
	}
	user, ok := k.Config.AuthInfos[ctx.AuthInfo]
	if !ok {
		return fmt.Errorf("context %q has no user: the bastion plugin needs one to hook into", name)
	}
	if !opts.AllowShared {
		if others := k.sharing(name, ctx); len(others) > 0 {
			return fmt.Errorf("the cluster or user of context %q is also used by %s; "+
				"they would go through the bastion too. Pass --allow-shared if that's what you want",
				name, strings.Join(others, ", "))
		}
	}

	original := user
	if IsWrapped(user) {
		if original, err = decodeOriginal(user.Exec); err != nil {
			return fmt.Errorf("context %q is already behind a bastion but its original credentials can't be read: %w", name, err)
		}
	} else if cluster.ProxyURL != "" {
		return fmt.Errorf("cluster %q already has proxy-url %s", ctx.Cluster, cluster.ProxyURL)
	}
	if err := checkSupported(original); err != nil {
		return fmt.Errorf("user %q: %w", ctx.AuthInfo, err)
	}

	blob, err := encodeOriginal(original)
	if err != nil {
		return err
	}
	wrapped := original.DeepCopy()
	clearCredentials(wrapped)
	wrapped.Exec = &clientcmdapi.ExecConfig{
		Command:         Command,
		Args:            Args(spec, opts.Refresh),
		Env:             []clientcmdapi.ExecEnvVar{{Name: EnvOriginal, Value: blob}},
		APIVersion:      "client.authentication.k8s.io/v1",
		InstallHint:     installHint,
		InteractiveMode: clientcmdapi.IfAvailableExecInteractiveMode,
	}
	if oe := original.Exec; oe != nil {
		// The original plugin's output is passed through, so kubectl must
		// expect its API version, and give it what it asked for.
		wrapped.Exec.APIVersion = oe.APIVersion
		wrapped.Exec.ProvideClusterInfo = oe.ProvideClusterInfo
		if oe.InteractiveMode == clientcmdapi.AlwaysExecInteractiveMode {
			wrapped.Exec.InteractiveMode = clientcmdapi.AlwaysExecInteractiveMode
		}
	}
	k.Config.AuthInfos[ctx.AuthInfo] = wrapped
	cluster.ProxyURL = spec.ProxyURL()
	return nil
}

// Unwrap takes the context out from behind its bastion and returns the
// tunnel it used.
func (k *Kubeconfig) Unwrap(contextName string) (tunnel.Spec, error) {
	name, ctx, err := k.ResolveContext(contextName)
	if err != nil {
		return tunnel.Spec{}, err
	}
	user := k.Config.AuthInfos[ctx.AuthInfo]
	if !IsWrapped(user) {
		return tunnel.Spec{}, fmt.Errorf("context %q is not behind a bastion", name)
	}
	spec, _, err := ParseArgs(user.Exec.Args)
	if err != nil {
		return tunnel.Spec{}, err
	}
	original, err := decodeOriginal(user.Exec)
	if err != nil {
		return tunnel.Spec{}, fmt.Errorf("can't restore the original credentials: %w", err)
	}
	original.LocationOfOrigin = user.LocationOfOrigin
	k.Config.AuthInfos[ctx.AuthInfo] = original
	if cluster, ok := k.Config.Clusters[ctx.Cluster]; ok && cluster.ProxyURL == spec.ProxyURL() {
		cluster.ProxyURL = ""
	}
	return spec, nil
}

// Entry is a context behind a bastion.
type Entry struct {
	Context string
	Spec    tunnel.Spec
	Err     error
}

// Entries lists the contexts behind a bastion, sorted by name.
func (k *Kubeconfig) Entries() []Entry {
	var out []Entry
	for name, ctx := range k.Config.Contexts {
		user := k.Config.AuthInfos[ctx.AuthInfo]
		if !IsWrapped(user) {
			continue
		}
		spec, _, err := ParseArgs(user.Exec.Args)
		out = append(out, Entry{Context: name, Spec: spec, Err: err})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Context < out[j].Context })
	return out
}

// PortFor returns the port already used by another context with the same
// hops and ssh options, so they share one tunnel; 0 if there's none.
func (k *Kubeconfig) PortFor(spec tunnel.Spec) int {
	for _, e := range k.Entries() {
		if e.Err == nil && slices.Equal(e.Spec.Jump, spec.Jump) && slices.Equal(e.Spec.SSHOptions, spec.SSHOptions) {
			return e.Spec.Port
		}
	}
	return 0
}

// IsWrapped reports whether the user entry runs the bastion plugin.
func IsWrapped(user *clientcmdapi.AuthInfo) bool {
	if user == nil || user.Exec == nil || len(user.Exec.Args) == 0 || user.Exec.Args[0] != "credential" {
		return false
	}
	base := strings.TrimSuffix(filepath.Base(user.Exec.Command), ".exe")
	return base == Command
}

// sharing lists the other contexts that use the same cluster or user.
func (k *Kubeconfig) sharing(name string, ctx *clientcmdapi.Context) []string {
	var others []string
	for n, c := range k.Config.Contexts {
		if n != name && (c.Cluster == ctx.Cluster || c.AuthInfo == ctx.AuthInfo) {
			others = append(others, n)
		}
	}
	sort.Strings(others)
	return others
}

func checkSupported(u *clientcmdapi.AuthInfo) error {
	switch {
	case u.AuthProvider != nil:
		return fmt.Errorf("auth-provider %q is not supported; switch to an exec plugin", u.AuthProvider.Name)
	case u.Username != "" || u.Password != "":
		return errors.New("basic auth (username/password) is not supported")
	case u.Exec == nil && u.Token == "" && u.TokenFile == "" &&
		u.ClientCertificate == "" && len(u.ClientCertificateData) == 0:
		return errors.New("it has no credentials (token, client certificate or exec plugin)")
	}
	return nil
}

func clearCredentials(u *clientcmdapi.AuthInfo) {
	u.Token, u.TokenFile = "", ""
	u.ClientCertificate, u.ClientCertificateData = "", nil
	u.ClientKey, u.ClientKeyData = "", nil
	u.Exec = nil
}

func encodeOriginal(u *clientcmdapi.AuthInfo) (string, error) {
	cfg := clientcmdapi.NewConfig()
	c := u.DeepCopy()
	c.LocationOfOrigin = ""
	cfg.AuthInfos[originalKey] = c
	b, err := clientcmd.Write(*cfg)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(b), nil
}

// DecodeOriginal reads the original user entry from the plugin's env value.
func DecodeOriginal(value string) (*clientcmdapi.AuthInfo, error) {
	b, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return nil, err
	}
	cfg, err := clientcmd.Load(b)
	if err != nil {
		return nil, err
	}
	u, ok := cfg.AuthInfos[originalKey]
	if !ok {
		return nil, errors.New("no user entry")
	}
	return u, nil
}

func decodeOriginal(e *clientcmdapi.ExecConfig) (*clientcmdapi.AuthInfo, error) {
	for _, v := range e.Env {
		if v.Name == EnvOriginal {
			return DecodeOriginal(v.Value)
		}
	}
	return nil, fmt.Errorf("%s is missing from the exec env", EnvOriginal)
}

// Args builds the exec plugin arguments for spec.
func Args(spec tunnel.Spec, refresh time.Duration) []string {
	args := []string{"credential", "--jump", strings.Join(spec.Jump, ","), "--port", strconv.Itoa(spec.Port)}
	for _, o := range spec.SSHOptions {
		args = append(args, "--ssh-option", o)
	}
	if spec.Idle > 0 {
		args = append(args, "--idle", spec.Idle.String())
	}
	if refresh != DefaultRefresh {
		args = append(args, "--refresh", refresh.String())
	}
	return args
}

// ParseArgs reads back what Args wrote.
func ParseArgs(args []string) (tunnel.Spec, time.Duration, error) {
	if len(args) == 0 || args[0] != "credential" {
		return tunnel.Spec{}, 0, errors.New("not a kubectl-bastion credential command")
	}
	fs := flag.NewFlagSet("credential", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var (
		jump, opts multiFlag
		spec       tunnel.Spec
		refresh    time.Duration
	)
	fs.Var(&jump, "jump", "")
	fs.Var(&opts, "ssh-option", "")
	fs.IntVar(&spec.Port, "port", 0, "")
	fs.DurationVar(&spec.Idle, "idle", 0, "")
	fs.DurationVar(&refresh, "refresh", DefaultRefresh, "")
	if err := fs.Parse(args[1:]); err != nil {
		return tunnel.Spec{}, 0, err
	}
	spec.Jump = tunnel.ParseJump(jump)
	spec.SSHOptions = opts
	if err := spec.Validate(); err != nil {
		return tunnel.Spec{}, 0, err
	}
	return spec, refresh, nil
}

type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }
