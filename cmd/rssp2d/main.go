// Command rssp2d is the RSSP-2 tunnel daemon.
//
// Usage:
//
//	rssp2d [config.yaml]
//
// With no argument the daemon searches config.yaml in the working
// directory, then in its parent. The YAML file lists every tunnel; all of
// them run in this process until Ctrl+C (or SIGTERM). There are no flags
// and no subcommands.
package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"

	"rssp2d/internal/config"
)

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	path := ""
	switch len(args) {
	case 0:
		p, err := findDefaultConfig(".")
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			return 2
		}
		path = p
	case 1:
		path = args[0]
	default:
		fmt.Fprintln(os.Stderr, "usage: rssp2d [config.yaml]")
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
	return runConfig(ctx, path)
}

// findDefaultConfig searches config.yaml in dir, then in dir's parent, and
// returns the first regular file found. The result is relative or absolute
// exactly like dir.
func findDefaultConfig(dir string) (string, error) {
	const name = "config.yaml"
	for _, c := range []string{filepath.Join(dir, name), filepath.Join(dir, "..", name)} {
		if fi, err := os.Stat(c); err == nil && !fi.IsDir() {
			return c, nil
		}
	}
	return "", fmt.Errorf("no %s in the working directory or its parent; usage: rssp2d [config.yaml]", name)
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
