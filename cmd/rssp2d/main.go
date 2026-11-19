// Command rssp2d is the RSSP-2 tunnel daemon.
//
// Usage:
//
//	rssp2d <config.yaml>
//
// The YAML file lists every tunnel; all of them run in this process until
// Ctrl+C (or SIGTERM). There are no flags and no subcommands.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"rssp2d/internal/config"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: rssp2d <config.yaml>")
		return 2
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, os.Interrupt, syscall.SIGTERM)
	defer signal.Stop(sigs)
	go func() {
		sig := <-sigs
		fmt.Fprintf(os.Stderr, "rssp2d: received termination signal (%v)\n", sig)
		// Restore the default disposition so a second Ctrl+C forces exit.
		signal.Stop(sigs)
		cancel()
	}()
	return runConfig(ctx, args[0])
}

// runConfig loads path and serves its tunnels until ctx ends.
func runConfig(ctx context.Context, path string) int {
	cfg, err := config.Load(path)
	if err != nil {
		fmt.Fprintf(os.Stderr, "rssp2d: %v\n", err)
		return 2
	}
	return runDaemon(ctx, cfg, config.StatusPath(path))
}
