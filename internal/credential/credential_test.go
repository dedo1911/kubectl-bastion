package credential

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

var now = time.Date(2026, 12, 11, 12, 0, 0, 0, time.UTC)

type execCredential struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Status     struct {
		Token                 string `json:"token"`
		ClientCertificateData string `json:"clientCertificateData"`
		ClientKeyData         string `json:"clientKeyData"`
		ExpirationTimestamp   string `json:"expirationTimestamp"`
	} `json:"status"`
}

func run(t *testing.T, u *clientcmdapi.AuthInfo, refresh time.Duration) execCredential {
	t.Helper()
	var out, errOut bytes.Buffer
	if err := Write(u, refresh, strings.NewReader(""), &out, &errOut, now); err != nil {
		t.Fatalf("Write: %v (stderr: %s)", err, errOut.String())
	}
	var c execCredential
	if err := json.Unmarshal(out.Bytes(), &c); err != nil {
		t.Fatalf("output is not JSON: %v: %s", err, out.String())
	}
	return c
}

func TestStaticToken(t *testing.T) {
	c := run(t, &clientcmdapi.AuthInfo{Token: "abc"}, 5*time.Minute)
	if c.APIVersion != apiVersionV1 || c.Kind != "ExecCredential" || c.Status.Token != "abc" {
		t.Fatalf("unexpected credential: %+v", c)
	}
	if c.Status.ExpirationTimestamp != "2026-12-11T12:05:00Z" {
		t.Fatalf("expiration = %q", c.Status.ExpirationTimestamp)
	}
	if c := run(t, &clientcmdapi.AuthInfo{Token: "abc"}, 0); c.Status.ExpirationTimestamp != "" {
		t.Fatal("refresh 0 must not set an expiration")
	}
}

func TestStaticFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name, data string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	c := run(t, &clientcmdapi.AuthInfo{
		TokenFile:         write("token", "from-file\n"),
		ClientCertificate: write("cert", "CERT"),
		ClientKeyData:     []byte("KEY"),
	}, 0)
	if c.Status.Token != "from-file" || c.Status.ClientCertificateData != "CERT" || c.Status.ClientKeyData != "KEY" {
		t.Fatalf("unexpected credential: %+v", c)
	}

	var out bytes.Buffer
	if err := Write(&clientcmdapi.AuthInfo{ClientCertificateData: []byte("CERT")}, 0, nil, &out, &out, now); err == nil {
		t.Fatal("a certificate without a key should fail")
	}
}

// TestHelperProcess stands in for an original exec plugin.
func TestHelperProcess(t *testing.T) {
	if os.Getenv("BASTION_HELPER") != "1" {
		return
	}
	fmt.Printf(`{"apiVersion":"client.authentication.k8s.io/v1beta1","kind":"ExecCredential","status":{"token":"%s","expirationTimestamp":"%s"}}`,
		os.Getenv("PLUGIN_TOKEN"), os.Getenv("PLUGIN_EXPIRY"))
	os.Exit(0)
}

func helperExec(expiry string) *clientcmdapi.AuthInfo {
	return &clientcmdapi.AuthInfo{Exec: &clientcmdapi.ExecConfig{
		Command: os.Args[0],
		Args:    []string{"-test.run=TestHelperProcess"},
		Env: []clientcmdapi.ExecEnvVar{
			{Name: "BASTION_HELPER", Value: "1"},
			{Name: "PLUGIN_TOKEN", Value: "from-plugin"},
			{Name: "PLUGIN_EXPIRY", Value: expiry},
		},
		InteractiveMode: clientcmdapi.NeverExecInteractiveMode,
	}}
}

func TestExecPassThrough(t *testing.T) {
	t.Setenv("KUBECTL_BASTION_ORIGINAL", "must-not-leak")

	// The plugin's token expires later than the refresh: capped.
	c := run(t, helperExec("2026-12-11T15:00:00Z"), 5*time.Minute)
	if c.APIVersion != "client.authentication.k8s.io/v1beta1" || c.Status.Token != "from-plugin" {
		t.Fatalf("plugin output not passed through: %+v", c)
	}
	if c.Status.ExpirationTimestamp != "2026-12-11T12:05:00Z" {
		t.Fatalf("expiration = %q, want capped", c.Status.ExpirationTimestamp)
	}

	// It expires earlier: kept.
	c = run(t, helperExec("2026-12-11T12:01:00Z"), 5*time.Minute)
	if c.Status.ExpirationTimestamp != "2026-12-11T12:01:00Z" {
		t.Fatalf("expiration = %q, want the plugin's", c.Status.ExpirationTimestamp)
	}
}
