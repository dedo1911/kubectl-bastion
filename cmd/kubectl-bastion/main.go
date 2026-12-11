// Command kubectl-bastion is a kubectl plugin that reaches clusters through
// SSH jump hosts.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"

	"github.com/dedo1911/kubectl-bastion/internal/cli"
)

var version = "dev"

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := cli.NewRootCmd(version).ExecuteContext(ctx); err != nil {
		fmt.Fprintln(os.Stderr, "kubectl-bastion:", err)
		stop()
		os.Exit(1)
	}
}
