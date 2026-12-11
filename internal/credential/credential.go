// Package credential produces the ExecCredential that kubectl expects from
// the bastion exec plugin, out of the user's original kubeconfig entry.
package credential

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"time"

	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

const apiVersionV1 = "client.authentication.k8s.io/v1"

// Write prints the credentials of original to stdout as an ExecCredential.
//
// Static credentials (token, token file, client certificate) are read and
// returned directly. An original exec plugin is run and its output passed
// through. In both cases the credential expires within refresh (unless
// refresh is zero), so long-running clients call the plugin again and a
// dropped tunnel gets reopened.
func Write(original *clientcmdapi.AuthInfo, refresh time.Duration, stdin io.Reader, stdout, stderr io.Writer, now time.Time) error {
	var out []byte
	var err error
	if original.Exec != nil {
		out, err = runExec(original.Exec, stdin, stderr)
	} else {
		out, err = static(original)
	}
	if err != nil {
		return err
	}
	if refresh > 0 {
		if out, err = capExpiry(out, now.Add(refresh)); err != nil {
			return err
		}
	}
	_, err = stdout.Write(out)
	return err
}

func static(u *clientcmdapi.AuthInfo) ([]byte, error) {
	status := map[string]any{}
	token := u.Token
	if token == "" && u.TokenFile != "" {
		b, err := os.ReadFile(u.TokenFile)
		if err != nil {
			return nil, fmt.Errorf("reading token file: %w", err)
		}
		token = strings.TrimSpace(string(b))
	}
	if token != "" {
		status["token"] = token
	}
	cert, err := dataOrFile(u.ClientCertificateData, u.ClientCertificate, "client certificate")
	if err != nil {
		return nil, err
	}
	key, err := dataOrFile(u.ClientKeyData, u.ClientKey, "client key")
	if err != nil {
		return nil, err
	}
	if (len(cert) == 0) != (len(key) == 0) {
		return nil, errors.New("the original user has a client certificate without a key, or the other way round")
	}
	if len(cert) > 0 {
		status["clientCertificateData"] = string(cert)
		status["clientKeyData"] = string(key)
	}
	if len(status) == 0 {
		return nil, errors.New("the original user has no credentials")
	}
	return json.Marshal(map[string]any{
		"apiVersion": apiVersionV1,
		"kind":       "ExecCredential",
		"status":     status,
	})
}

func dataOrFile(data []byte, path, what string) ([]byte, error) {
	if len(data) > 0 || path == "" {
		return data, nil
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", what, err)
	}
	return b, nil
}

// runExec runs the original exec plugin with the environment kubectl gave us
// (which includes KUBERNETES_EXEC_INFO) plus the plugin's own env entries.
func runExec(e *clientcmdapi.ExecConfig, stdin io.Reader, stderr io.Writer) ([]byte, error) {
	cmd := exec.Command(e.Command, e.Args...)
	env := make([]string, 0, len(os.Environ())+len(e.Env))
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "KUBECTL_BASTION_ORIGINAL=") {
			env = append(env, kv)
		}
	}
	for _, v := range e.Env {
		env = append(env, v.Name+"="+v.Value)
	}
	cmd.Env = env
	if e.InteractiveMode != clientcmdapi.NeverExecInteractiveMode {
		cmd.Stdin = stdin
	}
	var out bytes.Buffer
	cmd.Stdout = &out
	cmd.Stderr = stderr
	if err := cmd.Run(); err != nil {
		if errors.Is(err, exec.ErrNotFound) && e.InstallHint != "" {
			fmt.Fprintln(stderr, e.InstallHint)
		}
		return nil, fmt.Errorf("running the original credential plugin %s: %w", e.Command, err)
	}
	return out.Bytes(), nil
}

// capExpiry sets status.expirationTimestamp to limit, unless the credential
// already expires earlier. Other fields are left untouched.
func capExpiry(raw []byte, limit time.Time) ([]byte, error) {
	var cred map[string]any
	if err := json.Unmarshal(raw, &cred); err != nil {
		return nil, fmt.Errorf("decoding ExecCredential: %w", err)
	}
	status, _ := cred["status"].(map[string]any)
	if status == nil {
		return nil, errors.New("the ExecCredential has no status")
	}
	if s, ok := status["expirationTimestamp"].(string); ok && s != "" {
		if t, err := time.Parse(time.RFC3339, s); err == nil && t.Before(limit) {
			return raw, nil
		}
	}
	status["expirationTimestamp"] = limit.UTC().Format(time.RFC3339)
	return json.Marshal(cred)
}
