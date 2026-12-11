// Package cli wires up the kubectl-bastion command tree.
package cli

import (
	"fmt"
	"io"
	"net"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/dedo1911/kubectl-bastion/internal/credential"
	"github.com/dedo1911/kubectl-bastion/internal/kubeconfig"
	"github.com/dedo1911/kubectl-bastion/internal/tunnel"
	"github.com/spf13/cobra"
)

type globalOptions struct {
	kubeconfig string
}

func (g *globalOptions) load() (*kubeconfig.Kubeconfig, error) {
	return kubeconfig.Load(g.kubeconfig)
}

// NewRootCmd builds the root command.
func NewRootCmd(version string) *cobra.Command {
	g := &globalOptions{}
	root := &cobra.Command{
		Use:   "kubectl-bastion",
		Short: "Reach Kubernetes clusters through SSH jump hosts",
		Long: "kubectl-bastion puts kubeconfig contexts behind an SSH bastion. kubectl then\n" +
			"opens the SSH tunnel by itself, the first time it needs it.\n\n" +
			"  kubectl bastion add my-cluster --jump user@bastion.example.com\n" +
			"  kubectl --context my-cluster get nodes\n\n" +
			"The tunnel is an OpenSSH dynamic forward (ssh -D), so ~/.ssh/config, ssh-agent\n" +
			"and ProxyJump chains work as they do for ssh.",
		SilenceUsage:      true,
		SilenceErrors:     true,
		DisableAutoGenTag: true,
	}
	root.PersistentFlags().StringVar(&g.kubeconfig, "kubeconfig", "", "Path to the kubeconfig file (default $KUBECONFIG or ~/.kube/config)")
	root.AddCommand(
		newAddCmd(g),
		newRemoveCmd(g),
		newListCmd(g),
		newConnectCmd(g),
		newStopCmd(g),
		newCredentialCmd(),
		newVersionCmd(version),
	)
	return root
}

func newAddCmd(g *globalOptions) *cobra.Command {
	var (
		jump        []string
		sshOptions  []string
		port        int
		idle        time.Duration
		refresh     time.Duration
		allowShared bool
		connect     bool
	)
	cmd := &cobra.Command{
		Use:   "add [context] --jump [user@]host[:port]",
		Short: "Put a context behind an SSH jump host",
		Long: "add rewrites a kubeconfig context so that kubectl reaches its API server\n" +
			"through an SSH tunnel. The context's cluster gets a socks5 proxy-url and its\n" +
			"user an exec plugin that opens the tunnel and returns the user's original\n" +
			"credentials. Running add again on the same context changes the tunnel.\n\n" +
			"--jump takes ssh's syntax: [user@]host[:port] or a Host alias from\n" +
			"~/.ssh/config. Give several hops in order, comma separated or repeating the\n" +
			"flag; the last one is where connections to the API server start from.",
		Example: "  kubectl bastion add prod --jump ops@bastion.example.com\n" +
			"  kubectl bastion add prod --jump gw.example.com,10.0.0.5 --ssh-option IdentityFile=~/.ssh/prod\n" +
			"  kubectl bastion add --jump bastion   # the current context",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			kc, err := g.load()
			if err != nil {
				return err
			}
			name, _, err := kc.ResolveContext(firstArg(args))
			if err != nil {
				return err
			}
			spec := tunnel.Spec{Jump: tunnel.ParseJump(jump), SSHOptions: sshOptions, Idle: idle, Port: port}
			if spec.Port == 0 {
				spec.Port = kc.PortFor(spec)
			}
			if spec.Port == 0 {
				if spec.Port, err = freePort(); err != nil {
					return err
				}
			}
			if err := kc.Wrap(name, spec, kubeconfig.Options{Refresh: refresh, AllowShared: allowShared}); err != nil {
				return err
			}
			if err := kc.Save(); err != nil {
				return err
			}
			out := cmd.OutOrStdout()
			fmt.Fprintf(out, "Context %q now goes through %s (SOCKS5 proxy on %s).\n", name, spec.Route(), spec.Address())
			if connect {
				return tunnel.Ensure(cmd.Context(), spec, cmd.ErrOrStderr())
			}
			fmt.Fprintf(out, "kubectl opens the tunnel on first use. To open it now: kubectl bastion connect %s\n", name)
			return nil
		},
	}
	f := cmd.Flags()
	f.StringSliceVarP(&jump, "jump", "J", nil, "SSH hop(s) to go through, in order (required)")
	f.StringArrayVarP(&sshOptions, "ssh-option", "o", nil, "Extra ssh option as Key=Value (repeatable)")
	f.IntVar(&port, "port", 0, "Local SOCKS5 port (default: the port of a context with the same hops, else a free one)")
	f.DurationVar(&idle, "idle", 0, "Close the tunnel after this long without kubectl calls (0 keeps it open; "+
		"an idle timeout also cuts long streams such as logs -f or port-forward)")
	f.DurationVar(&refresh, "refresh", kubeconfig.DefaultRefresh, "How often long-running clients re-check the tunnel (0 disables)")
	f.BoolVar(&allowShared, "allow-shared", false, "Allow changing a cluster or user that other contexts also use")
	f.BoolVar(&connect, "connect", false, "Open the tunnel right away")
	_ = cmd.MarkFlagRequired("jump")
	return cmd
}

func newRemoveCmd(g *globalOptions) *cobra.Command {
	var keepTunnel bool
	cmd := &cobra.Command{
		Use:     "remove [context]",
		Aliases: []string{"rm"},
		Short:   "Take a context out from behind its jump host",
		Long:    "remove restores the context's original credentials and drops its proxy-url.",
		Args:    cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			kc, err := g.load()
			if err != nil {
				return err
			}
			name, _, err := kc.ResolveContext(firstArg(args))
			if err != nil {
				return err
			}
			spec, err := kc.Unwrap(name)
			if err != nil {
				return err
			}
			if err := kc.Save(); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Context %q no longer goes through %s.\n", name, spec.Route())
			if keepTunnel {
				return nil
			}
			for _, e := range kc.Entries() {
				if e.Err == nil && e.Spec.Key() == spec.Key() {
					return nil // still used by another context
				}
			}
			return tunnel.Stop(spec)
		},
	}
	cmd.Flags().BoolVar(&keepTunnel, "keep-tunnel", false, "Leave the tunnel running")
	return cmd
}

func newListCmd(g *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:     "list",
		Aliases: []string{"ls"},
		Short:   "List contexts behind a jump host and their tunnels",
		Args:    cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			kc, err := g.load()
			if err != nil {
				return err
			}
			return printEntries(cmd.OutOrStdout(), kc.Entries())
		},
	}
}

func printEntries(w io.Writer, entries []kubeconfig.Entry) error {
	if len(entries) == 0 {
		_, err := fmt.Fprintln(w, "No context goes through a jump host. Add one with: kubectl bastion add <context> --jump <host>")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "CONTEXT\tJUMP\tPROXY\tTUNNEL")
	for _, e := range entries {
		if e.Err != nil {
			fmt.Fprintf(tw, "%s\t-\t-\tinvalid: %v\n", e.Context, e.Err)
			continue
		}
		state := "down"
		if st, err := tunnel.Check(e.Spec); err == nil && st.Running {
			state = "up"
			if st.PID > 0 {
				state = fmt.Sprintf("up (pid %d)", st.PID)
			}
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", e.Context, strings.Join(e.Spec.Jump, ","), e.Spec.Address(), state)
	}
	return tw.Flush()
}

func newConnectCmd(g *globalOptions) *cobra.Command {
	return &cobra.Command{
		Use:   "connect [context]",
		Short: "Open a context's tunnel now",
		Long: "connect opens the tunnel ahead of time, e.g. to type a key passphrase before\n" +
			"starting a tool that can't prompt for it.",
		Args: cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			spec, name, err := specOf(g, firstArg(args))
			if err != nil {
				return err
			}
			if err := tunnel.Ensure(cmd.Context(), spec, cmd.ErrOrStderr()); err != nil {
				return err
			}
			fmt.Fprintf(cmd.OutOrStdout(), "Tunnel for %q is up: %s via %s.\n", name, spec.Address(), spec.Route())
			return nil
		},
	}
}

func newStopCmd(g *globalOptions) *cobra.Command {
	var all bool
	cmd := &cobra.Command{
		Use:   "stop [context...]",
		Short: "Close tunnels",
		Long:  "stop closes the tunnel of each given context (the current one by default), or every tunnel with --all.",
		RunE: func(cmd *cobra.Command, args []string) error {
			kc, err := g.load()
			if err != nil {
				return err
			}
			specs := map[string]tunnel.Spec{}
			if all {
				for _, e := range kc.Entries() {
					if e.Err == nil {
						specs[e.Spec.Key()] = e.Spec
					}
				}
			} else {
				if len(args) == 0 {
					args = []string{""}
				}
				for _, a := range args {
					spec, _, err := specFrom(kc, a)
					if err != nil {
						return err
					}
					specs[spec.Key()] = spec
				}
			}
			keys := make([]string, 0, len(specs))
			for k := range specs {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				s := specs[k]
				if err := tunnel.Stop(s); err != nil {
					return err
				}
				fmt.Fprintf(cmd.OutOrStdout(), "Stopped tunnel via %s (%s).\n", s.Route(), s.Address())
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&all, "all", false, "Stop every tunnel of the kubeconfig")
	return cmd
}

// newCredentialCmd is the exec credential plugin that kubectl runs. Its
// arguments are written by `add`, so it parses them with the same code that
// reads them back.
func newCredentialCmd() *cobra.Command {
	return &cobra.Command{
		Use:                "credential",
		Short:              "Exec credential plugin called by kubectl (not for direct use)",
		Hidden:             true,
		DisableFlagParsing: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			spec, refresh, err := kubeconfig.ParseArgs(append([]string{"credential"}, args...))
			if err != nil {
				return err
			}
			value := os.Getenv(kubeconfig.EnvOriginal)
			if value == "" {
				return fmt.Errorf("%s is not set: run this through kubectl, from a context set up with `kubectl bastion add`", kubeconfig.EnvOriginal)
			}
			original, err := kubeconfig.DecodeOriginal(value)
			if err != nil {
				return fmt.Errorf("decoding %s: %w", kubeconfig.EnvOriginal, err)
			}
			if err := tunnel.Ensure(cmd.Context(), spec, os.Stderr); err != nil {
				return err
			}
			return credential.Write(original, refresh, os.Stdin, os.Stdout, os.Stderr, time.Now())
		},
	}
}

func newVersionCmd(version string) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Print the version",
		Args:  cobra.NoArgs,
		Run: func(cmd *cobra.Command, _ []string) {
			fmt.Fprintln(cmd.OutOrStdout(), version)
		},
	}
}

func specOf(g *globalOptions, context string) (tunnel.Spec, string, error) {
	kc, err := g.load()
	if err != nil {
		return tunnel.Spec{}, "", err
	}
	return specFrom(kc, context)
}

func specFrom(kc *kubeconfig.Kubeconfig, context string) (tunnel.Spec, string, error) {
	name, ctx, err := kc.ResolveContext(context)
	if err != nil {
		return tunnel.Spec{}, "", err
	}
	user := kc.Config.AuthInfos[ctx.AuthInfo]
	if !kubeconfig.IsWrapped(user) {
		return tunnel.Spec{}, "", fmt.Errorf("context %q is not behind a bastion", name)
	}
	spec, _, err := kubeconfig.ParseArgs(user.Exec.Args)
	return spec, name, err
}

func firstArg(args []string) string {
	if len(args) > 0 {
		return args[0]
	}
	return ""
}

func freePort() (int, error) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, fmt.Errorf("finding a free port: %w", err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port, nil
}
