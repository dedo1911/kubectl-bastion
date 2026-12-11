# kubectl-bastion

A `kubectl` plugin for Kubernetes clusters whose API server you can only reach
through an SSH jump host.

Put a context behind a bastion once, then use `kubectl` (or k9s, Helm, Lens,
anything built on client-go) as usual. The SSH tunnel opens by itself the first
time it's needed.

```sh
kubectl bastion add prod --jump ops@bastion.example.com
kubectl --context prod get nodes
```

## How it works

`add` rewrites two entries of the context in your kubeconfig:

```yaml
clusters:
- name: prod
  cluster:
    server: https://10.0.0.10:6443          # unchanged
    proxy-url: socks5://127.0.0.1:41871     # added
users:
- name: prod-admin
  user:
    exec:                                   # replaces the credentials
      apiVersion: client.authentication.k8s.io/v1
      command: kubectl-bastion
      args: [credential, --jump, ops@bastion.example.com, --port, "41871"]
      env:
      - name: KUBECTL_BASTION_ORIGINAL
        value: <the original user entry, base64>
      interactiveMode: IfAvailable
```

- **proxy-url** makes client-go send every request through a local SOCKS5
  proxy. The proxy is an OpenSSH dynamic forward (`ssh -D`), so the API server's
  name is resolved on the far side and TLS still checks the real server name.
- **The exec plugin** is the hook that opens the tunnel. kubectl calls it
  before its first request. `kubectl-bastion credential` starts the tunnel if
  it isn't running, then hands kubectl the user's **original credentials**: a
  token, a token file, a client certificate, or the output of the original exec
  plugin (such as `kubectl oidc-login get-token`), which
  is passed through untouched.

The original credentials have to move into the exec entry: kubectl skips exec
plugins for users that already have a token. They stay in your kubeconfig,
base64 encoded, and `remove` puts them back.

### The tunnel

The tunnel is plain OpenSSH, started as:

```sh
ssh -f -N -M -S <state dir>/<id>.sock [-J hop1,hop2] -D 127.0.0.1:<port> <last hop>
```

so everything you have set up for ssh works: `~/.ssh/config` aliases and
options, ssh-agent, hardware keys, `known_hosts`, ProxyJump chains. Passphrase
and host-key prompts appear on your terminal the first time kubectl needs the
tunnel.

The ssh process runs as a control master in the background and is shared by
every context with the same hops, port and ssh options. It stays up until you
run `kubectl bastion stop`, the connection drops, or the `--idle` timeout
passes. The next kubectl call after it's gone starts a new one.

Credentials returned by the plugin expire after 5 minutes (`--refresh`), so
long-running clients such as k9s call it again and reopen a dropped tunnel.
Tokens with an earlier expiry keep theirs. The original exec plugin is called
that often too; plugins that cache their tokens, as most do, don't mind.

## Install

kubectl-bastion needs OpenSSH (`ssh` on your `PATH`). The binary has to be on
the `PATH` that kubectl sees, since kubectl runs it as the exec plugin.

With Homebrew (macOS and Linux):

```sh
brew tap dedo1911/kubectl-bastion https://github.com/dedo1911/kubectl-bastion
brew install dedo1911/kubectl-bastion/kubectl-bastion
```

Use the full name the first time: Homebrew doesn't load casks from third-party
taps by their short name until they are trusted, and installing by full name
trusts it. Afterwards `brew upgrade kubectl-bastion` keeps it up to date.

From the [releases](https://github.com/dedo1911/kubectl-bastion/releases):
archives for Linux, macOS and Windows (amd64 and arm64). Put `kubectl-bastion`
somewhere on your `PATH`. On macOS, clear the quarantine flag of a binary you
download by hand first: `xattr -d com.apple.quarantine kubectl-bastion`
(Homebrew does this for you).

With Go 1.27+:

```sh
go install github.com/dedo1911/kubectl-bastion/cmd/kubectl-bastion@latest
```

or, from a clone, `make install`. Check that kubectl finds it:

```sh
kubectl plugin list
```

## Usage

```sh
# Put a context behind a bastion (the current context if none is given)
kubectl bastion add prod --jump ops@bastion.example.com

# Several hops, in order: the last one connects to the API server
kubectl bastion add prod --jump gw.example.com,ops@10.0.0.5:2222

# Extra ssh options
kubectl bastion add prod --jump bastion -o IdentityFile=~/.ssh/prod -o User=ops

# Contexts behind a bastion and their tunnels
kubectl bastion list

# Open the tunnel now (e.g. to type a passphrase before starting k9s)
kubectl bastion connect prod

# Close tunnels
kubectl bastion stop prod
kubectl bastion stop --all

# Restore the original context
kubectl bastion remove prod
```

Run `add` again on a context to change its tunnel; its original credentials are
kept.

### `add` flags

| Flag | Default | Purpose |
| ---- | ------- | ------- |
| `--jump`, `-J` | required | SSH hops, `[user@]host[:port]` or `~/.ssh/config` aliases, comma separated or repeated |
| `--ssh-option`, `-o` | none | Extra `ssh -o Key=Value` options, repeatable. They take precedence over the plugin's defaults |
| `--port` | reused or free | Local SOCKS5 port. Contexts with the same hops share the port, and the tunnel |
| `--idle` | `0` | Close the tunnel after this long without kubectl calls. `0` keeps it open |
| `--refresh` | `5m` | How long a returned credential stays valid (see above). `0` disables |
| `--allow-shared` | off | Allow changing a cluster or user that other contexts also use |
| `--connect` | off | Open the tunnel right away |

About `--idle`: OpenSSH closes an idle control master even while forwarded
connections are open, so a `kubectl logs -f` or `port-forward` that runs longer
than the timeout, with no other kubectl calls in between, gets cut. That's why
it's off by default.

### Contexts managed by other tools

If a context's user is an exec plugin (OIDC login, cloud provider token
helpers, ...), `kubectl-bastion` runs it after opening the tunnel and passes
its output through, so token refresh keeps working.

Tools that rewrite the context (e.g. by fetching a fresh kubeconfig) undo the
bastion setup: run `kubectl bastion add` again afterwards.

### Environment

| Variable | Purpose |
| -------- | ------- |
| `KUBECTL_BASTION_SSH` | ssh binary to run instead of `ssh` |
| `KUBECTL_BASTION_STATE_DIR` | Where control sockets, locks and ssh logs go (default: the user cache dir, e.g. `~/.cache/kubectl-bastion` or `~/Library/Caches/kubectl-bastion`) |

## Security notes

- The SOCKS5 proxy listens on `127.0.0.1` without authentication, as `ssh -D`
  does: other users and programs on your machine can use the tunnel while it's
  open.
- The original credentials stay in the kubeconfig, base64 encoded, not
  encrypted. Treat the file as you did before.
- The ssh process doesn't get the credentials in its environment.

## Limitations

- Users authenticating with `auth-provider` (removed from kubectl) or with
  basic auth are not supported.
- `proxy-url` with SOCKS5 doesn't carry the old SPDY streaming protocol. Recent
  kubectl versions use WebSockets for `exec`, `attach`, `cp` and
  `port-forward`, which work.
- On Windows, OpenSSH has no control master: the tunnel is a detached ssh
  process tracked by a pid file, it can't prompt for passphrases (load your
  key into ssh-agent), and `--idle` is not available.

## Development

```sh
make test     # go test ./...
make build    # bin/kubectl-bastion
make install  # go install with the version stamped
```

Releases are built by GoReleaser when a `v*` tag is pushed. The same job
publishes the archives and updates the Homebrew cask in `Casks/`.
